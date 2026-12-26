package node_test

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"testing"

	ztnav1 "github.com/vpn-ztna/vpn-ztna/gen/go/ztna/v1"
	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/node"
	"github.com/vpn-ztna/vpn-ztna/internal/wg"
)

func TestSaveAndLoadStateAndDenyUnverifiedMap(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")

	want := node.AgentState{
		NodeID:        "n1",
		TenantID:      "t1",
		Name:          "laptop-1",
		DNSDomain:     "acme.ztna.local",
		OverlayIPv4:   "100.64.0.2",
		OverlayIPv6:   "fd00:100::2",
		OverlayCIDRv4: "100.64.0.0/24",
		OverlayCIDRv6: "fd00:100::/64",
	}
	if err := node.SaveState(path, want); err != nil {
		t.Fatalf("SaveState: %v", err)
	}
	got, err := node.LoadState(path)
	if err != nil {
		t.Fatalf("LoadState: %v", err)
	}
	if got.NodeID != want.NodeID || got.OverlayIPv4 != want.OverlayIPv4 {
		t.Fatalf("state mismatch: got %+v, want %+v", got, want)
	}

	ag, err := node.NewAgent(got, wg.NewFakeTunnel(), clock.System(), slog.Default())
	if err != nil {
		t.Fatalf("NewAgent: %v", err)
	}
	err = ag.ApplyNetworkMap(context.Background(), &ztnav1.NetworkMap{Version: 1})
	if !errors.Is(err, node.ErrMissingVerifyKey) {
		t.Fatalf("expected ErrMissingVerifyKey, got %v", err)
	}
}
