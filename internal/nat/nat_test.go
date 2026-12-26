package nat_test

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/vpn-ztna/vpn-ztna/internal/nat"
	"github.com/vpn-ztna/vpn-ztna/internal/relay"
)

func TestSTUNDiscoveryAndParallelPathProbe(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Start two local STUN servers (simulating two candidate endpoints).
	udp1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udp1.Close() }()
	go func() { _ = relay.ServeSTUN(ctx, udp1) }()

	udp2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udp2.Close() }()
	go func() { _ = relay.ServeSTUN(ctx, udp2) }()

	clientConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = clientConn.Close() }()

	reflexive, err := nat.DiscoverPublicEndpoint(ctx, clientConn, udp1.LocalAddr().String())
	if err != nil {
		t.Fatalf("DiscoverPublicEndpoint: %v", err)
	}
	if !reflexive.IsValid() || reflexive.Port() == 0 {
		t.Fatalf("invalid reflexive endpoint: %v", reflexive)
	}

	// Parallel probe races working and unreachable candidates and selects working path.
	best, err := nat.ProbeBestPath(ctx, []string{"127.0.0.1:1", udp2.LocalAddr().String()})
	if err != nil {
		t.Fatalf("ProbeBestPath: %v", err)
	}
	if best.Endpoint != udp2.LocalAddr().String() {
		t.Fatalf("expected %s, got %s", udp2.LocalAddr().String(), best.Endpoint)
	}

	// Deny: no reachable candidates returns ErrNoDirectPath.
	if _, err := nat.ProbeBestPath(ctx, nil); !errors.Is(err, nat.ErrNoDirectPath) {
		t.Fatalf("expected ErrNoDirectPath, got %v", err)
	}
}
