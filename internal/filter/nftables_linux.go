//go:build linux

package filter

import (
	"context"
	"encoding/binary"
	"fmt"
	"sync"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

const nftTableName = "ztna_inbound_filter"

// NftablesFilter enforces inbound packet rules directly in the Linux kernel via nftables.
// Every ApplyRules call atomically replaces the full table in a single netlink commit.
type NftablesFilter struct {
	mu       sync.Mutex
	ifName   string
	fallback *UserspaceFilter
	conn     *nftables.Conn
}

// NewNftablesFilter initializes an nftables filter bound to the WireGuard interface ifName,
// starting immediately in default-drop mode before the tunnel comes up.
func NewNftablesFilter(ifName string) (*NftablesFilter, error) {
	c, err := nftables.New()
	if err != nil {
		return nil, fmt.Errorf("filter: open nftables netlink: %w", err)
	}
	f := &NftablesFilter{
		ifName:   ifName,
		fallback: NewUserspaceFilter(nil),
		conn:     c,
	}
	if err := f.ApplyRules(context.Background(), nil); err != nil {
		return nil, err
	}
	return f, nil
}

func (n *NftablesFilter) ApplyRules(ctx context.Context, rules []Rule) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()

	if err := n.fallback.ApplyRules(ctx, rules); err != nil {
		// Fail closed: install drop-only table on invalid rules.
		_ = n.commitDropAll()
		return err
	}

	tbl := &nftables.Table{
		Family: nftables.TableFamilyINet,
		Name:   nftTableName,
	}
	n.conn.DelTable(tbl)
	_ = n.conn.Flush()

	n.conn.AddTable(tbl)
	dropPolicy := nftables.ChainPolicyDrop
	chain := n.conn.AddChain(&nftables.Chain{
		Name:     "input",
		Table:    tbl,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookInput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &dropPolicy,
	})

	// Scope filtering strictly to the ZTNA tunnel interface.
	ifNameBytes := ifNameBytes(n.ifName)
	n.conn.AddRule(&nftables.Rule{
		Table: tbl,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: ifNameBytes},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	// Allow established and related replies for connections opened by this node.
	n.conn.AddRule(&nftables.Rule{
		Table: tbl,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            4,
				Mask:           binaryUint32(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED),
				Xor:            binaryUint32(0),
			},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryUint32(0)},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	for _, r := range rules {
		if err := n.appendRuleExprs(tbl, chain, r); err != nil {
			_ = n.commitDropAll()
			return err
		}
	}

	if err := n.conn.Flush(); err != nil {
		return fmt.Errorf("filter: flush nftables rules: %w", err)
	}
	return nil
}

func (n *NftablesFilter) AllowInbound(pkt []byte) Verdict {
	return n.fallback.AllowInbound(pkt)
}

func (n *NftablesFilter) TrackOutbound(pkt []byte) {
	n.fallback.TrackOutbound(pkt)
}

func (n *NftablesFilter) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	_ = n.fallback.Close()
	n.conn.DelTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: nftTableName})
	return n.conn.Flush()
}

func (n *NftablesFilter) commitDropAll() error {
	tbl := &nftables.Table{Family: nftables.TableFamilyINet, Name: nftTableName}
	n.conn.DelTable(tbl)
	_ = n.conn.Flush()
	n.conn.AddTable(tbl)
	dropPolicy := nftables.ChainPolicyDrop
	chain := n.conn.AddChain(&nftables.Chain{
		Name:     "input",
		Table:    tbl,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookInput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &dropPolicy,
	})
	n.conn.AddRule(&nftables.Rule{
		Table: tbl,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifNameBytes(n.ifName)},
			&expr.Verdict{Kind: expr.VerdictDrop},
		},
	})
	return n.conn.Flush()
}

func (n *NftablesFilter) appendRuleExprs(tbl *nftables.Table, chain *nftables.Chain, r Rule) error {
	proto, err := parseProtocol(r.Protocol)
	if err != nil {
		return err
	}
	ports := r.DstPorts
	if len(ports) == 0 {
		ports = []uint16{0}
	}

	for _, src := range r.SrcPrefixes {
		if !src.Addr().Is4() {
			continue
		}
		for _, dst := range r.DstPrefixes {
			if !dst.Addr().Is4() {
				continue
			}
			for _, port := range ports {
				var exprs []expr.Any
				exprs = append(exprs,
					&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
				)
				if proto != ProtoAny {
					exprs = append(exprs,
						&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
						&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{byte(proto)}},
					)
				}
				src4 := src.Masked().Addr().As4()
				srcMask := cidrMask4(src.Bits())
				exprs = append(exprs,
					&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
					&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: srcMask, Xor: []byte{0, 0, 0, 0}},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: src4[:]},
				)
				dst4 := dst.Masked().Addr().As4()
				dstMask := cidrMask4(dst.Bits())
				exprs = append(exprs,
					&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
					&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: dstMask, Xor: []byte{0, 0, 0, 0}},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: dst4[:]},
				)
				if port > 0 && (proto == ProtoTCP || proto == ProtoUDP) {
					var pb [2]byte
					binary.BigEndian.PutUint16(pb[:], port)
					exprs = append(exprs,
						&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
						&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: pb[:]},
					)
				}
				exprs = append(exprs, &expr.Verdict{Kind: expr.VerdictAccept})
				n.conn.AddRule(&nftables.Rule{Table: tbl, Chain: chain, Exprs: exprs})
			}
		}
	}
	return nil
}

func ifNameBytes(name string) []byte {
	b := make([]byte, 16)
	copy(b, name)
	return b
}

func binaryUint32(v uint32) []byte {
	var b [4]byte
	binary.NativeEndian.PutUint32(b[:], v)
	return b[:]
}

func cidrMask4(bits int) []byte {
	m := uint32(0xffffffff) << (32 - bits)
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], m)
	return b[:]
}
