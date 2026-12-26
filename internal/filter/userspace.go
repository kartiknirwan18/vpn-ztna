package filter

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vpn-ztna/vpn-ztna/internal/clock"
)

const (
	conntrackShards    = 16
	maxEntriesPerShard = 4096
	tcpFlowTTL         = 5 * time.Minute
	udpFlowTTL         = 2 * time.Minute
	icmpFlowTTL        = 30 * time.Second
)

type compiledRule struct {
	proto       Protocol
	srcPrefixes []netip.Prefix
	dstPrefixes []netip.Prefix
	ports       map[uint16]struct{} // nil/empty means all ports when proto is any/icmp
}

type compiledRuleSet struct {
	dropAll bool
	rules   []compiledRule
}

type flowKey struct {
	proto      Protocol
	localIP    netip.Addr
	remoteIP   netip.Addr
	localPort  uint16
	remotePort uint16
	icmpID     uint16
}

type flowEntry struct {
	expiresAtNano int64
}

type conntrackShard struct {
	mu      sync.Mutex
	entries map[flowKey]flowEntry
}

// UserspaceFilter is a zero-allocation, atomic-swap stateful inbound packet filter.
type UserspaceFilter struct {
	clock  clock.Clock
	active atomic.Pointer[compiledRuleSet]
	shards [conntrackShards]conntrackShard
}

// NewUserspaceFilter creates a stateful filter starting in default-drop mode.
func NewUserspaceFilter(clk clock.Clock) *UserspaceFilter {
	if clk == nil {
		clk = clock.System()
	}
	f := &UserspaceFilter{clock: clk}
	for i := range f.shards {
		f.shards[i].entries = make(map[flowKey]flowEntry, 64)
	}
	f.active.Store(&compiledRuleSet{dropAll: true})
	return f
}

// ApplyRules validates and compiles rules, then atomically swaps them into place.
// On empty or invalid rules, the filter switches to drop-all (fail closed).
func (f *UserspaceFilter) ApplyRules(ctx context.Context, rules []Rule) error {
	if err := ctx.Err(); err != nil {
		f.active.Store(&compiledRuleSet{dropAll: true})
		return err
	}
	if len(rules) == 0 {
		f.active.Store(&compiledRuleSet{dropAll: true})
		return nil
	}

	compiled := make([]compiledRule, 0, len(rules))
	for _, r := range rules {
		proto, err := parseProtocol(r.Protocol)
		if err != nil {
			f.active.Store(&compiledRuleSet{dropAll: true})
			return err
		}
		if len(r.SrcPrefixes) == 0 || len(r.DstPrefixes) == 0 {
			f.active.Store(&compiledRuleSet{dropAll: true})
			return ErrInvalidRuleSet
		}
		for _, pfx := range r.SrcPrefixes {
			if !pfx.IsValid() {
				f.active.Store(&compiledRuleSet{dropAll: true})
				return ErrInvalidRuleSet
			}
		}
		for _, pfx := range r.DstPrefixes {
			if !pfx.IsValid() {
				f.active.Store(&compiledRuleSet{dropAll: true})
				return ErrInvalidRuleSet
			}
		}
		var portMap map[uint16]struct{}
		if len(r.DstPorts) > 0 {
			portMap = make(map[uint16]struct{}, len(r.DstPorts))
			for _, port := range r.DstPorts {
				if port == 0 {
					f.active.Store(&compiledRuleSet{dropAll: true})
					return ErrInvalidRuleSet
				}
				portMap[port] = struct{}{}
			}
		}
		compiled = append(compiled, compiledRule{
			proto:       proto,
			srcPrefixes: slices.Clone(r.SrcPrefixes),
			dstPrefixes: slices.Clone(r.DstPrefixes),
			ports:       portMap,
		})
	}

	f.active.Store(&compiledRuleSet{
		dropAll: false,
		rules:   compiled,
	})
	return nil
}

// TrackOutbound records an outbound packet so stateful replies can return.
func (f *UserspaceFilter) TrackOutbound(pkt []byte) {
	p := ParsePacket(pkt)
	if !p.Valid {
		return
	}
	key := flowKey{
		proto:      p.Proto,
		localIP:    p.SrcIP,
		remoteIP:   p.DstIP,
		localPort:  p.SrcPort,
		remotePort: p.DstPort,
		icmpID:     p.ICMPID,
	}
	nowNano := f.clock.Now().UnixNano()
	ttl := flowTTL(p.Proto)
	f.insertFlow(key, nowNano+int64(ttl))
}

// AllowInbound evaluates an inbound packet against stateful conntrack and the atomic rule set.
func (f *UserspaceFilter) AllowInbound(pkt []byte) Verdict {
	p := ParsePacket(pkt)
	if !p.Valid {
		return Drop
	}
	rs := f.active.Load()
	if rs == nil || rs.dropAll {
		return Drop
	}

	// Check stateful return traffic for outbound connections opened by this node.
	if f.isEstablishedInboundReply(p) {
		return Allow
	}

	// Evaluate compiled inbound allow rules (default drop).
	for i := range rs.rules {
		r := &rs.rules[i]
		if !matchProtocol(r.proto, p.Proto) {
			continue
		}
		if !matchPrefixSlice(r.srcPrefixes, p.SrcIP) {
			continue
		}
		if !matchPrefixSlice(r.dstPrefixes, p.DstIP) {
			continue
		}
		if len(r.ports) > 0 {
			if p.Proto != ProtoTCP && p.Proto != ProtoUDP {
				continue
			}
			if _, ok := r.ports[p.DstPort]; !ok {
				continue
			}
		}
		return Allow
	}
	return Drop
}

func (f *UserspaceFilter) Close() error {
	f.active.Store(&compiledRuleSet{dropAll: true})
	return nil
}

func (f *UserspaceFilter) isEstablishedInboundReply(p ParsedPacket) bool {
	if p.Proto == ProtoICMP && p.ICMPType != 0 { // 0 = Echo Reply
		return false
	}
	if p.Proto == ProtoICMPv6 && p.ICMPType != 129 { // 129 = Echo Reply
		return false
	}
	key := flowKey{
		proto:      p.Proto,
		localIP:    p.DstIP,
		remoteIP:   p.SrcIP,
		localPort:  p.DstPort,
		remotePort: p.SrcPort,
		icmpID:     p.ICMPID,
	}
	shard := &f.shards[shardIndex(key)]
	nowNano := f.clock.Now().UnixNano()

	shard.mu.Lock()
	entry, ok := shard.entries[key]
	if ok && entry.expiresAtNano > nowNano {
		shard.entries[key] = flowEntry{expiresAtNano: nowNano + int64(flowTTL(p.Proto))}
		shard.mu.Unlock()
		return true
	}
	if ok {
		delete(shard.entries, key)
	}
	shard.mu.Unlock()
	return false
}

func (f *UserspaceFilter) insertFlow(key flowKey, expiresAtNano int64) {
	shard := &f.shards[shardIndex(key)]
	shard.mu.Lock()
	if len(shard.entries) >= maxEntriesPerShard {
		// Evict expired entries first, then one arbitrary entry if still full.
		nowNano := f.clock.Now().UnixNano()
		for k, v := range shard.entries {
			if v.expiresAtNano <= nowNano {
				delete(shard.entries, k)
			}
		}
		if len(shard.entries) >= maxEntriesPerShard {
			for k := range shard.entries {
				delete(shard.entries, k)
				break
			}
		}
	}
	shard.entries[key] = flowEntry{expiresAtNano: expiresAtNano}
	shard.mu.Unlock()
}

func shardIndex(k flowKey) int {
	h := uint32(k.proto)*31 + uint32(k.localPort)*131 + uint32(k.remotePort)*257 + uint32(k.icmpID)
	return int(h % conntrackShards)
}

func flowTTL(p Protocol) time.Duration {
	switch p {
	case ProtoTCP:
		return tcpFlowTTL
	case ProtoUDP:
		return udpFlowTTL
	default:
		return icmpFlowTTL
	}
}

func matchProtocol(ruleProto, pktProto Protocol) bool {
	if ruleProto == ProtoAny {
		return true
	}
	if ruleProto == ProtoICMP && pktProto == ProtoICMPv6 {
		return true
	}
	return ruleProto == pktProto
}

func matchPrefixSlice(prefixes []netip.Prefix, ip netip.Addr) bool {
	for i := range prefixes {
		if prefixes[i].Contains(ip) {
			return true
		}
	}
	return false
}
