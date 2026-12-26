// Package filter implements a stateful, default-drop inbound packet filter
// with both a zero-alloc userspace backend and a Linux kernel nftables backend.
package filter

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

var (
	ErrInvalidRuleSet = errors.New("filter: invalid rule set")
)

// Verdict is the packet filter decision.
type Verdict uint8

const (
	Drop  Verdict = 0
	Allow Verdict = 1
)

func (v Verdict) String() string {
	if v == Allow {
		return "allow"
	}
	return "drop"
}

// Protocol identifies an IP transport protocol.
type Protocol uint8

const (
	ProtoAny    Protocol = 0
	ProtoICMP   Protocol = 1
	ProtoTCP    Protocol = 6
	ProtoUDP    Protocol = 17
	ProtoICMPv6 Protocol = 58
)

// Rule represents one inbound allow rule compiled from policy.
type Rule struct {
	SrcPrefixes []netip.Prefix
	DstPrefixes []netip.Prefix
	DstPorts    []uint16
	Protocol    string // "tcp", "udp", "icmp", "any"
}

// Filter is the packet filter contract enforced between the tunnel and OS interface.
type Filter interface {
	ApplyRules(ctx context.Context, rules []Rule) error
	AllowInbound(pkt []byte) Verdict
	TrackOutbound(pkt []byte)
	Close() error
}

// ParsedPacket is a stack-allocated representation of an IP packet header.
type ParsedPacket struct {
	Version  uint8
	Proto    Protocol
	SrcIP    netip.Addr
	DstIP    netip.Addr
	SrcPort  uint16
	DstPort  uint16
	ICMPType uint8
	ICMPID   uint16
	TCPFlags uint8
	Valid    bool
}

// ParsePacket decodes IPv4 or IPv6 + TCP/UDP/ICMP headers with zero heap allocations.
func ParsePacket(pkt []byte) ParsedPacket {
	if len(pkt) < 1 {
		return ParsedPacket{}
	}
	version := pkt[0] >> 4
	switch version {
	case 4:
		return parseIPv4(pkt)
	case 6:
		return parseIPv6(pkt)
	default:
		return ParsedPacket{}
	}
}

func parseIPv4(pkt []byte) ParsedPacket {
	if len(pkt) < 20 {
		return ParsedPacket{}
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return ParsedPacket{}
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen < ihl || totalLen > len(pkt) {
		return ParsedPacket{}
	}
	proto := Protocol(pkt[9])
	var src4, dst4 [4]byte
	copy(src4[:], pkt[12:16])
	copy(dst4[:], pkt[16:20])

	p := ParsedPacket{
		Version: 4,
		Proto:   proto,
		SrcIP:   netip.AddrFrom4(src4),
		DstIP:   netip.AddrFrom4(dst4),
	}
	// Do not parse transport ports on non-initial IP fragments.
	fragOff := binary.BigEndian.Uint16(pkt[6:8]) & 0x1fff
	if fragOff != 0 {
		p.Valid = true
		return p
	}
	return parseTransport(p, pkt[ihl:totalLen])
}

func parseIPv6(pkt []byte) ParsedPacket {
	if len(pkt) < 40 {
		return ParsedPacket{}
	}
	payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
	if 40+payloadLen > len(pkt) {
		return ParsedPacket{}
	}
	proto := Protocol(pkt[6])
	var src6, dst6 [16]byte
	copy(src6[:], pkt[8:24])
	copy(dst6[:], pkt[24:40])
	p := ParsedPacket{
		Version: 6,
		Proto:   proto,
		SrcIP:   netip.AddrFrom16(src6),
		DstIP:   netip.AddrFrom16(dst6),
	}
	return parseTransport(p, pkt[40:40+payloadLen])
}

func parseTransport(p ParsedPacket, l4 []byte) ParsedPacket {
	switch p.Proto {
	case ProtoTCP:
		if len(l4) < 20 {
			return ParsedPacket{}
		}
		p.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		p.DstPort = binary.BigEndian.Uint16(l4[2:4])
		p.TCPFlags = l4[13]
		p.Valid = true
		return p
	case ProtoUDP:
		if len(l4) < 8 {
			return ParsedPacket{}
		}
		p.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		p.DstPort = binary.BigEndian.Uint16(l4[2:4])
		p.Valid = true
		return p
	case ProtoICMP, ProtoICMPv6:
		if len(l4) < 8 {
			return ParsedPacket{}
		}
		p.ICMPType = l4[0]
		p.ICMPID = binary.BigEndian.Uint16(l4[4:6])
		p.Valid = true
		return p
	default:
		return ParsedPacket{}
	}
}

func parseProtocol(s string) (Protocol, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "any":
		return ProtoAny, nil
	case "tcp":
		return ProtoTCP, nil
	case "udp":
		return ProtoUDP, nil
	case "icmp":
		return ProtoICMP, nil
	case "icmpv6":
		return ProtoICMPv6, nil
	default:
		return 0, fmt.Errorf("%w: unknown protocol %q", ErrInvalidRuleSet, s)
	}
}
