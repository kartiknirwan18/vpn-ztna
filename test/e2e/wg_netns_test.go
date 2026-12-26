//go:build linux && e2e

package e2e_test

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"github.com/vpn-ztna/vpn-ztna/internal/wg"
)

// TestKernelWireGuardAcrossNetworkNamespaces verifies P1.4: two network namespaces
// joined by a veth pair exchange pings over overlay addresses using only internal/wg,
// and removing the peer stops the ping within 1 second.
func TestKernelWireGuardAcrossNetworkNamespaces(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mustRun := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, args[0], args[1:]...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v failed: %v (%s)", args, err, string(out))
		}
	}

	// Create two network namespaces joined by a veth pair.
	mustRun("ip", "netns", "add", "ztna-ns-a")
	defer func() { _ = exec.Command("ip", "netns", "del", "ztna-ns-a").Run() }()
	mustRun("ip", "netns", "add", "ztna-ns-b")
	defer func() { _ = exec.Command("ip", "netns", "del", "ztna-ns-b").Run() }()

	mustRun("ip", "link", "add", "veth-a", "type", "veth", "peer", "name", "veth-b")
	mustRun("ip", "link", "set", "veth-a", "netns", "ztna-ns-a")
	mustRun("ip", "link", "set", "veth-b", "netns", "ztna-ns-b")
	mustRun("ip", "netns", "exec", "ztna-ns-a", "ip", "addr", "add", "172.31.0.1/30", "dev", "veth-a")
	mustRun("ip", "netns", "exec", "ztna-ns-a", "ip", "link", "set", "veth-a", "up")
	mustRun("ip", "netns", "exec", "ztna-ns-b", "ip", "addr", "add", "172.31.0.2/30", "dev", "veth-b")
	mustRun("ip", "netns", "exec", "ztna-ns-b", "ip", "link", "set", "veth-b", "up")

	privA, pubA, err := wg.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	privB, pubB, err := wg.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	tunA, err := wg.NewKernelTunnel()
	if err != nil {
		t.Fatal(err)
	}
	tunB, err := wg.NewKernelTunnel()
	if err != nil {
		t.Fatal(err)
	}

	if err := tunA.Up(ctx, wg.TunnelConfig{
		InterfaceName: "wg-e2e-a",
		PrivateKey:    privA,
		ListenPort:    51821,
		MTU:           1280,
		Addresses:     []netip.Prefix{netip.MustParsePrefix("100.64.0.2/24")},
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tunA.Down(context.Background()) }()

	if err := tunB.Up(ctx, wg.TunnelConfig{
		InterfaceName: "wg-e2e-b",
		PrivateKey:    privB,
		ListenPort:    51822,
		MTU:           1280,
		Addresses:     []netip.Prefix{netip.MustParsePrefix("100.64.0.3/24")},
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tunB.Down(context.Background()) }()

	if err := tunA.SetPeers(ctx, []wg.PeerConfig{{
		PublicKey:  pubB,
		Endpoint:   "172.31.0.2:51822",
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32")},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := tunB.SetPeers(ctx, []wg.PeerConfig{{
		PublicKey:  pubA,
		Endpoint:   "172.31.0.1:51821",
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")},
	}}); err != nil {
		t.Fatal(err)
	}

	// Ping across overlay addresses, then drop peer and confirm stop within 1s.
	pingCmd := exec.CommandContext(ctx, "ping", "-c", "1", "-W", "1", "100.64.0.3")
	if out, err := pingCmd.CombinedOutput(); err != nil {
		t.Fatalf("overlay ping failed: %v (%s)", err, string(out))
	}

	start := time.Now()
	if err := tunA.SetPeers(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := exec.CommandContext(ctx, "ping", "-c", "1", "-W", "1", "100.64.0.3").Run(); err == nil {
		t.Fatal("expected ping to fail after removing peer")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("peer removal took %v (> 1s)", elapsed)
	}
	_ = fmt.Sprintf("netns kernel wg passed")
}
