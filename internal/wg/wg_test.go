package wg_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/vpn-ztna/vpn-ztna/internal/wg"
)

func TestTunnelDenyCasesAndPeerDiffPreservesSession(t *testing.T) {
	ctx := context.Background()
	ft := wg.NewFakeTunnel()

	// Deny: SetPeers / Stats before Up must fail.
	if err := ft.SetPeers(ctx, nil); !errors.Is(err, wg.ErrNotUp) {
		t.Fatalf("expected ErrNotUp before Up, got %v", err)
	}
	if _, err := ft.Stats(ctx); !errors.Is(err, wg.ErrNotUp) {
		t.Fatalf("expected ErrNotUp on Stats before Up, got %v", err)
	}
	// Deny: invalid config (missing key/addresses).
	if err := ft.Up(ctx, wg.TunnelConfig{InterfaceName: "ztna0"}); !errors.Is(err, wg.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig, got %v", err)
	}

	priv, _, err := wg.GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	cfg := wg.TunnelConfig{
		InterfaceName: "ztna0",
		PrivateKey:    priv,
		ListenPort:    51820,
		MTU:           1280,
		Addresses:     []netip.Prefix{netip.MustParsePrefix("100.64.0.2/24")},
	}
	if err := ft.Up(ctx, cfg); err != nil {
		t.Fatalf("Up failed: %v", err)
	}
	if err := ft.Up(ctx, cfg); !errors.Is(err, wg.ErrAlreadyUp) {
		t.Fatalf("expected ErrAlreadyUp on second Up, got %v", err)
	}

	_, peerA, _ := wg.GenerateKeyPair()
	_, peerB, _ := wg.GenerateKeyPair()
	_, peerC, _ := wg.GenerateKeyPair()

	if err := ft.SetPeers(ctx, []wg.PeerConfig{
		{PublicKey: peerA, Endpoint: "1.1.1.1:51820", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32")}},
		{PublicKey: peerB, Endpoint: "2.2.2.2:51820", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.4/32")}},
	}); err != nil {
		t.Fatalf("initial SetPeers: %v", err)
	}
	sessA := ft.SessionID(peerA)
	if sessA == 0 {
		t.Fatal("expected non-zero session ID for peerA")
	}

	// Replace list with peerA unchanged and peerC replacing peerB.
	if err := ft.SetPeers(ctx, []wg.PeerConfig{
		{PublicKey: peerA, Endpoint: "1.1.1.1:51820", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32")}},
		{PublicKey: peerC, Endpoint: "3.3.3.3:51820", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.5/32")}},
	}); err != nil {
		t.Fatalf("diff SetPeers: %v", err)
	}
	if got := ft.SessionID(peerA); got != sessA {
		t.Fatalf("unchanged peerA session changed: want %d, got %d", sessA, got)
	}
	if got := ft.SessionID(peerB); got != 0 {
		t.Fatalf("removed peerB still has session %d", got)
	}
	lastDiff := ft.DiffLog[len(ft.DiffLog)-1]
	if len(lastDiff.Unchanged) != 1 || lastDiff.Unchanged[0] != peerA {
		t.Fatalf("expected peerA in Unchanged diff, got %+v", lastDiff)
	}
}

func TestUserspaceNetstackTwoNodesCommunicateAndRevoke(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	privA, pubA, err := wg.GenerateKeyPair()
	if err != nil {
		t.Fatalf("keygen A: %v", err)
	}
	privB, pubB, err := wg.GenerateKeyPair()
	if err != nil {
		t.Fatalf("keygen B: %v", err)
	}

	var tnetA, tnetB *netstack.Net
	tunA := wg.NewUserspaceTunnel(func(cfg wg.TunnelConfig) (tun.Device, error) {
		d, n, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("100.64.0.2")}, nil, 1280)
		tnetA = n
		return d, err
	})
	tunB := wg.NewUserspaceTunnel(func(cfg wg.TunnelConfig) (tun.Device, error) {
		d, n, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("100.64.0.3")}, nil, 1280)
		tnetB = n
		return d, err
	})

	if err := tunA.Up(ctx, wg.TunnelConfig{
		InterfaceName: "utun-a",
		PrivateKey:    privA,
		ListenPort:    0,
		MTU:           1280,
		Addresses:     []netip.Prefix{netip.MustParsePrefix("100.64.0.2/24")},
	}); err != nil {
		t.Fatalf("tunA Up: %v", err)
	}
	defer func() { _ = tunA.Down(context.Background()) }()

	if err := tunB.Up(ctx, wg.TunnelConfig{
		InterfaceName: "utun-b",
		PrivateKey:    privB,
		ListenPort:    0,
		MTU:           1280,
		Addresses:     []netip.Prefix{netip.MustParsePrefix("100.64.0.3/24")},
	}); err != nil {
		t.Fatalf("tunB Up: %v", err)
	}
	defer func() { _ = tunB.Down(context.Background()) }()

	statsA, err := tunA.Stats(ctx)
	if err != nil {
		t.Fatalf("statsA: %v", err)
	}
	statsB, err := tunB.Stats(ctx)
	if err != nil {
		t.Fatalf("statsB: %v", err)
	}

	if err := tunA.SetPeers(ctx, []wg.PeerConfig{{
		PublicKey:  pubB,
		Endpoint:   fmt.Sprintf("127.0.0.1:%d", statsB.ListenPort),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32")},
	}}); err != nil {
		t.Fatalf("tunA SetPeers: %v", err)
	}
	if err := tunB.SetPeers(ctx, []wg.PeerConfig{{
		PublicKey:  pubA,
		Endpoint:   fmt.Sprintf("127.0.0.1:%d", statsA.ListenPort),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")},
	}}); err != nil {
		t.Fatalf("tunB SetPeers: %v", err)
	}

	// Start an HTTP server inside B's WireGuard overlay stack.
	ln, err := tnetB.ListenTCP(&net.TCPAddr{IP: net.ParseIP("100.64.0.3"), Port: 8080})
	if err != nil {
		t.Fatalf("tnetB ListenTCP: %v", err)
	}
	defer func() { _ = ln.Close() }()

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "mesh-ok")
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	client := &http.Client{
		Transport: &http.Transport{DialContext: tnetA.DialContext},
		Timeout:   3 * time.Second,
	}
	targetURL := "http://100.64.0.3:8080/ping"
	resp, err := client.Get(targetURL)
	if err != nil {
		t.Fatalf("HTTP over WireGuard failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "mesh-ok" {
		t.Fatalf("unexpected overlay body: %q", string(body))
	}

	// Removing peer B from tunA must immediately stop overlay reachability.
	if err := tunA.SetPeers(ctx, nil); err != nil {
		t.Fatalf("remove peerB: %v", err)
	}
	shortClient := &http.Client{
		Transport: &http.Transport{DialContext: tnetA.DialContext},
		Timeout:   400 * time.Millisecond,
	}
	shortResp, err := shortClient.Get(targetURL)
	if shortResp != nil && shortResp.Body != nil {
		_ = shortResp.Body.Close()
	}
	if err == nil {
		t.Fatal("expected HTTP over WireGuard to fail after peer removal")
	}
}
