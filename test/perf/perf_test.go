package perf_test

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/filter"
	"github.com/vpn-ztna/vpn-ztna/internal/policy"
)

func makeRules(n int) []filter.Rule {
	rules := make([]filter.Rule, n)
	for i := 0; i < n; i++ {
		b2 := byte((i >> 8) & 0xff)
		b3 := byte(i & 0xff)
		rules[i] = filter.Rule{
			SrcPrefixes: []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, b2, b3}), 32)},
			DstPrefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")},
			DstPorts:    []uint16{443},
			Protocol:    "tcp",
		}
	}
	return rules
}

func makeBenchmarkTCPPacket(src [4]byte) []byte {
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 40)
	pkt[9] = byte(filter.ProtoTCP)
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], []byte{100, 64, 0, 1})
	binary.BigEndian.PutUint16(pkt[20:22], 51234)
	binary.BigEndian.PutUint16(pkt[22:24], 443)
	pkt[32] = 0x50
	pkt[33] = 0x10
	return pkt
}

func BenchmarkUserspaceFilter1000Rules(b *testing.B) {
	f := filter.NewUserspaceFilter(clock.NewFake(time.Unix(1700000000, 0)))
	if err := f.ApplyRules(context.Background(), makeRules(1000)); err != nil {
		b.Fatal(err)
	}
	pkt := makeBenchmarkTCPPacket([4]byte{100, 64, 3, 200})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if f.AllowInbound(pkt) != filter.Allow {
			b.Fatal("expected allow")
		}
	}
}

func BenchmarkUserspaceFilter10000Rules(b *testing.B) {
	f := filter.NewUserspaceFilter(clock.NewFake(time.Unix(1700000000, 0)))
	if err := f.ApplyRules(context.Background(), makeRules(10000)); err != nil {
		b.Fatal(err)
	}
	pkt := makeBenchmarkTCPPacket([4]byte{100, 64, 38, 100})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if f.AllowInbound(pkt) != filter.Allow {
			b.Fatal("expected allow")
		}
	}
}

func BenchmarkPolicyCompile100Nodes(b *testing.B) {
	now := time.Unix(1700000000, 0)
	nodes := make([]policy.NodeInput, 100)
	for i := range nodes {
		nodes[i] = policy.NodeInput{
			ID:          uuid.New(),
			Name:        fmt.Sprintf("node-%d", i),
			Tags:        []string{"mesh"},
			WGPubKey:    make([]byte, 32),
			OverlayIP:   netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)}),
			OverlayIPv6: netip.MustParseAddr("fd00::1"),
			Status:      "online",
		}
	}
	snap := policy.Snapshot{
		TenantID: uuid.New(),
		Now:      now,
		Nodes:    nodes,
		Policies: []policy.PolicyInput{{
			ID:        uuid.New(),
			Name:      "mesh-443",
			Enabled:   true,
			Mode:      "enforce",
			Ports:     []uint16{443},
			Protocols: []string{"tcp"},
			CedarText: `permit (principal in Tag::"mesh", action == Action::"connect", resource in Tag::"mesh") when { context.port == 443 && context.protocol == "tcp" };`,
		}},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := policy.Compile(snap); err != nil {
			b.Fatal(err)
		}
	}
}
