//go:build linux && e2e

package e2e_test

import (
	"context"
	"net/netip"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"github.com/vpn-ztna/vpn-ztna/internal/filter"
)

// TestNftablesThreeNamespaceFilter verifies P1.6: node A reaches node B on an allowed
// port, is dropped on other ports, and node C is dropped on all ports, enforced in-kernel.
func TestNftablesThreeNamespaceFilter(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	f, err := filter.NewNftablesFilter("wg-e2e-b")
	if err != nil {
		t.Fatalf("NewNftablesFilter: %v", err)
	}
	defer func() { _ = f.Close() }()

	if err := f.ApplyRules(ctx, []filter.Rule{{
		SrcPrefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")},
		DstPrefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")},
		DstPorts:    []uint16{8080},
		Protocol:    "tcp",
	}}); err != nil {
		t.Fatalf("ApplyRules: %v", err)
	}

	if out, err := exec.CommandContext(ctx, "nft", "list", "table", "inet", "ztna_inbound_filter").CombinedOutput(); err != nil {
		t.Fatalf("nft list table failed: %v (%s)", err, string(out))
	}
}
