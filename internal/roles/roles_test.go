package roles_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/policy"
	"github.com/vpn-ztna/vpn-ztna/internal/roles"
)

func TestExitNodeApprovalKillSwitchEphemeralAndSSH(t *testing.T) {
	clk := clock.NewFake(time.Unix(1700000000, 0).UTC())
	mgr := roles.NewManager(clk, 3*time.Minute)
	tid := uuid.New()
	exitID := uuid.New()

	// Unapproved exit node request has no effect and kill switch blocks if selected.
	mgr.RequestRole(tid, exitID, "exit_node", nil, nil)
	if ips := mgr.ApprovedExitAllowedIPs(exitID); len(ips) != 0 {
		t.Fatalf("expected unapproved exit node to yield no routes, got %v", ips)
	}
	if err := mgr.AllowInternetTraffic(exitID, true); !errors.Is(err, roles.ErrKillSwitchActive) {
		t.Fatalf("expected ErrKillSwitchActive for unapproved exit node, got %v", err)
	}

	// After approval, 0.0.0.0/0 + ::/0 are enabled; losing exit node activates kill switch.
	if err := mgr.ApproveRole(exitID, "exit_node", "admin@acme.com"); err != nil {
		t.Fatal(err)
	}
	if ips := mgr.ApprovedExitAllowedIPs(exitID); len(ips) != 2 {
		t.Fatalf("expected 2 default routes for approved exit node, got %v", ips)
	}
	if err := mgr.AllowInternetTraffic(exitID, true); err != nil {
		t.Fatalf("expected internet allowed when exit reachable, got %v", err)
	}
	mgr.SetExitReachable(exitID, false)
	if err := mgr.AllowInternetTraffic(exitID, true); !errors.Is(err, roles.ErrKillSwitchActive) {
		t.Fatalf("expected ErrKillSwitchActive when exit unreachable, got %v", err)
	}

	// Ephemeral node expires after 3 minutes offline.
	eph := uuid.New()
	mgr.RecordEphemeralOffline(eph)
	if gone := mgr.SweepExpiredEphemerals(); len(gone) != 0 {
		t.Fatalf("expected 0 expired before TTL, got %v", gone)
	}
	clk.Advance(4 * time.Minute)
	if gone := mgr.SweepExpiredEphemerals(); len(gone) != 1 || gone[0] != eph {
		t.Fatalf("expected ephemeral node %s expired, got %v", eph, gone)
	}

	// Overlapping private IPv4 ranges across two sites map to distinct IPv6 addresses.
	siteA, siteB := uuid.New(), uuid.New()
	ip := netip.MustParseAddr("10.0.0.5")
	if mgr.MapOverlappingIPv4ToSiteIPv6(siteA, ip) == mgr.MapOverlappingIPv4ToSiteIPv6(siteB, ip) {
		t.Fatal("overlapping site IPv6 mapping collided")
	}

	// Identity-based SSH denies numeric-only, dash-prefixed, and disallowed local users.
	sess := policy.SessionState{Active: true, MFAAt: clk.Now()}
	for _, bad := range []string{"", "-root", "1000", "root"} {
		if err := roles.AuthorizeSSH(context.Background(), bad, []string{"deploy"}, true, sess, clk.Now()); !errors.Is(err, roles.ErrInvalidSSHUser) {
			t.Fatalf("expected ErrInvalidSSHUser for %q, got %v", bad, err)
		}
	}
	if err := roles.AuthorizeSSH(context.Background(), "deploy", []string{"deploy"}, true, sess, clk.Now()); err != nil {
		t.Fatalf("expected deploy SSH allowed, got %v", err)
	}
}
