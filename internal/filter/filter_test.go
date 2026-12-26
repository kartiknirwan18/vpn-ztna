package filter_test

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/filter"
)

func buildIPv4TCP(srcIP, dstIP string, srcPort, dstPort uint16, flags uint8) []byte {
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 40)
	pkt[9] = byte(filter.ProtoTCP)
	s4 := netip.MustParseAddr(srcIP).As4()
	d4 := netip.MustParseAddr(dstIP).As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	pkt[32] = 0x50
	pkt[33] = flags
	return pkt
}

func buildIPv4UDP(srcIP, dstIP string, srcPort, dstPort uint16) []byte {
	pkt := make([]byte, 28)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 28)
	pkt[9] = byte(filter.ProtoUDP)
	s4 := netip.MustParseAddr(srcIP).As4()
	d4 := netip.MustParseAddr(dstIP).As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], 8)
	return pkt
}

func buildIPv4ICMP(srcIP, dstIP string, typ uint8, id uint16) []byte {
	pkt := make([]byte, 28)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 28)
	pkt[9] = byte(filter.ProtoICMP)
	s4 := netip.MustParseAddr(srcIP).As4()
	d4 := netip.MustParseAddr(dstIP).As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	pkt[20] = typ
	binary.BigEndian.PutUint16(pkt[24:26], id)
	return pkt
}

func TestUserspaceFilterDefaultDropStatefulAndAtomicSwap(t *testing.T) {
	ctx := context.Background()
	clk := clock.NewFake(time.Unix(1700000000, 0).UTC())
	f := filter.NewUserspaceFilter(clk)
	defer func() { _ = f.Close() }()

	// 1. Default-drop before any rules are applied.
	pktA := buildIPv4TCP("100.64.0.10", "100.64.0.20", 40000, 5432, 0x02)
	if v := f.AllowInbound(pktA); v != filter.Drop {
		t.Fatalf("expected Drop before rules loaded, got %v", v)
	}

	// 2. Apply valid rule: node A (100.64.0.10) -> node B (100.64.0.20) on tcp/5432.
	err := f.ApplyRules(ctx, []filter.Rule{{
		SrcPrefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.10/32")},
		DstPrefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.20/32")},
		DstPorts:    []uint16{5432},
		Protocol:    "tcp",
	}})
	if err != nil {
		t.Fatalf("ApplyRules: %v", err)
	}

	if v := f.AllowInbound(pktA); v != filter.Allow {
		t.Fatalf("expected Allow for node A on 5432, got %v", v)
	}
	if v := f.AllowInbound(buildIPv4TCP("100.64.0.10", "100.64.0.20", 40000, 22, 0x02)); v != filter.Drop {
		t.Fatalf("expected Drop for node A on disallowed port 22, got %v", v)
	}
	if v := f.AllowInbound(buildIPv4TCP("100.64.0.30", "100.64.0.20", 40000, 5432, 0x02)); v != filter.Drop {
		t.Fatalf("expected Drop for unauthorized node C, got %v", v)
	}

	// 3. Stateful outbound tracking for TCP, UDP, and ICMP replies.
	f.TrackOutbound(buildIPv4TCP("100.64.0.20", "100.64.0.99", 55000, 443, 0x02))
	if v := f.AllowInbound(buildIPv4TCP("100.64.0.99", "100.64.0.20", 443, 55000, 0x12)); v != filter.Allow {
		t.Fatalf("expected Allow for TCP reply to outbound connection, got %v", v)
	}

	f.TrackOutbound(buildIPv4UDP("100.64.0.20", "100.64.0.53", 51000, 53))
	if v := f.AllowInbound(buildIPv4UDP("100.64.0.53", "100.64.0.20", 53, 51000)); v != filter.Allow {
		t.Fatalf("expected Allow for UDP reply to outbound flow, got %v", v)
	}

	f.TrackOutbound(buildIPv4ICMP("100.64.0.20", "100.64.0.8", 8, 4242))
	if v := f.AllowInbound(buildIPv4ICMP("100.64.0.8", "100.64.0.20", 0, 4242)); v != filter.Allow {
		t.Fatalf("expected Allow for ICMP echo reply, got %v", v)
	}
	if v := f.AllowInbound(buildIPv4ICMP("100.64.0.8", "100.64.0.20", 8, 4242)); v != filter.Drop {
		t.Fatalf("expected Drop for unsolicited ICMP echo request, got %v", v)
	}

	// 4. Invalid rule compilation fails closed to drop-all.
	err = f.ApplyRules(ctx, []filter.Rule{{Protocol: "bogus"}})
	if !errors.Is(err, filter.ErrInvalidRuleSet) {
		t.Fatalf("expected ErrInvalidRuleSet, got %v", err)
	}
	if v := f.AllowInbound(pktA); v != filter.Drop {
		t.Fatalf("expected Drop after failed rule compile, got %v", v)
	}
}

func TestUserspaceFilterZeroAllocsPerPacket(t *testing.T) {
	ctx := context.Background()
	f := filter.NewUserspaceFilter(clock.NewFake(time.Unix(1700000000, 0).UTC()))
	if err := f.ApplyRules(ctx, []filter.Rule{{
		SrcPrefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.10/32")},
		DstPrefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.20/32")},
		DstPorts:    []uint16{5432},
		Protocol:    "tcp",
	}}); err != nil {
		t.Fatal(err)
	}
	pkt := buildIPv4TCP("100.64.0.10", "100.64.0.20", 40000, 5432, 0x10)
	allocs := testing.AllocsPerRun(100, func() {
		if f.AllowInbound(pkt) != filter.Allow {
			t.Fatal("unexpected drop")
		}
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocations per packet, got %v", allocs)
	}
}
