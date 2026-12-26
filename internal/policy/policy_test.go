package policy_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vpn-ztna/vpn-ztna/internal/policy"
)

func baseSnapshot(now time.Time) (policy.Snapshot, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID) {
	tid := uuid.New()
	aliceID := uuid.New()
	bobID := uuid.New()
	aliceNode := uuid.New()
	bobNode := uuid.New()
	webNode := uuid.New()
	dbNode := uuid.New()

	snap := policy.Snapshot{
		TenantID:   tid,
		DNSDomain:  "acme.ztna.local",
		MapVersion: 10,
		Now:        now,
		Users: []policy.UserInput{
			{ID: aliceID, Email: "alice@acme.com", Status: "active", Groups: []string{"engineering", "sre"}},
			{ID: bobID, Email: "bob@acme.com", Status: "active", Groups: []string{"sales"}},
		},
		Nodes: []policy.NodeInput{
			{
				ID:          aliceNode,
				Name:        "alice-laptop",
				UserID:      &aliceID,
				WGPubKey:    []byte("alice-wg-key-0000000000000000000"),
				OverlayIP:   netip.MustParseAddr("100.64.0.10"),
				OverlayIPv6: netip.MustParseAddr("fd00::10"),
				Posture:     policy.PostureFacts{Managed: true, DiskEncrypted: true, EDRRunning: true, OS: "macos", OSVersion: "15.2"},
				RiskScore:   10,
				Status:      "online",
				Session:     policy.SessionState{Active: true, MFAMethod: "passkey", MFAAt: now.Add(-30 * time.Minute), ExpiresAt: now.Add(8 * time.Hour)},
			},
			{
				ID:          bobNode,
				Name:        "bob-laptop",
				UserID:      &bobID,
				WGPubKey:    []byte("bob-wg-key-000000000000000000000"),
				OverlayIP:   netip.MustParseAddr("100.64.0.11"),
				OverlayIPv6: netip.MustParseAddr("fd00::11"),
				Posture:     policy.PostureFacts{Managed: true, DiskEncrypted: true, EDRRunning: true, OS: "windows", OSVersion: "11"},
				RiskScore:   20,
				Status:      "online",
				Session:     policy.SessionState{Active: true, MFAMethod: "totp", MFAAt: now.Add(-15 * time.Minute), ExpiresAt: now.Add(8 * time.Hour)},
			},
			{
				ID:          webNode,
				Name:        "web-prod-1",
				Tags:        []string{"web-prod"},
				WGPubKey:    []byte("web-wg-key-000000000000000000000"),
				OverlayIP:   netip.MustParseAddr("100.64.0.20"),
				OverlayIPv6: netip.MustParseAddr("fd00::20"),
				Posture:     policy.PostureFacts{Managed: true, DiskEncrypted: true, EDRRunning: true, OS: "linux", OSVersion: "24.04"},
				Status:      "online",
			},
			{
				ID:          dbNode,
				Name:        "db-prod-1",
				Tags:        []string{"db-prod"},
				WGPubKey:    []byte("db-wg-key-0000000000000000000000"),
				OverlayIP:   netip.MustParseAddr("100.64.0.30"),
				OverlayIPv6: netip.MustParseAddr("fd00::30"),
				Posture:     policy.PostureFacts{Managed: true, DiskEncrypted: true, EDRRunning: true, OS: "linux", OSVersion: "24.04"},
				Status:      "online",
			},
		},
		Policies: []policy.PolicyInput{
			{
				ID:        uuid.New(),
				Name:      "eng-to-web",
				Enabled:   true,
				Mode:      "enforce",
				Ports:     []uint16{443, 8443},
				Protocols: []string{"tcp"},
				CedarText: `permit (
					principal in Group::"engineering",
					action == Action::"connect",
					resource in Tag::"web-prod"
				) when {
					context.device.managed &&
					context.device.disk_encrypted &&
					context.risk.score < 70 &&
					context.session.mfa_age_minutes < 480 &&
					(context.port == 443 || context.port == 8443) &&
					context.protocol == "tcp"
				};`,
			},
			{
				ID:        uuid.New(),
				Name:      "sre-passkey-to-db",
				Enabled:   true,
				Mode:      "enforce",
				Ports:     []uint16{5432},
				Protocols: []string{"tcp"},
				CedarText: `permit (
					principal in Group::"sre",
					action == Action::"connect",
					resource in Tag::"db-prod"
				) when {
					context.session.mfa_method == "passkey" &&
					context.port == 5432 &&
					context.protocol == "tcp"
				};`,
			},
			{
				ID:        uuid.New(),
				Name:      "web-to-db",
				Enabled:   true,
				Mode:      "enforce",
				Ports:     []uint16{5432, 80, 22},
				Protocols: []string{"tcp", "udp"},
				CedarText: `permit (
					principal in Tag::"web-prod",
					action == Action::"connect",
					resource in Tag::"db-prod"
				) when {
					context.port == 5432 && context.protocol == "tcp"
				};`,
			},
		},
	}
	return snap, aliceNode, bobNode, webNode, dbNode, aliceID
}

func TestPolicyCompilerTable55Cases(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()

	type tc struct {
		name      string
		mutate    func(s *policy.Snapshot)
		srcNode   int // index in Nodes
		dstNode   int // index in Nodes
		port      uint16
		proto     string
		wantAllow bool
	}

	var cases []tc

	// 1-10: Base positive & negative cases (default deny, ports, protocols, cross-node).
	cases = append(cases,
		tc{"alice->web 443 tcp allow", nil, 0, 2, 443, "tcp", true},
		tc{"alice->web 8443 tcp allow", nil, 0, 2, 8443, "tcp", true},
		tc{"alice->web 22 tcp deny", nil, 0, 2, 22, "tcp", false},
		tc{"alice->web 443 udp deny", nil, 0, 2, 443, "udp", false},
		tc{"alice->db 5432 tcp allow (passkey)", nil, 0, 3, 5432, "tcp", true},
		tc{"alice->db 80 tcp deny", nil, 0, 3, 80, "tcp", false},
		tc{"bob->web 443 tcp deny (sales group)", nil, 1, 2, 443, "tcp", false},
		tc{"bob->db 5432 tcp deny", nil, 1, 3, 5432, "tcp", false},
		tc{"web->db 5432 tcp allow", nil, 2, 3, 5432, "tcp", true},
		tc{"web->db 80 tcp deny", nil, 2, 3, 80, "tcp", false},
		tc{"web->db 5432 udp deny", nil, 2, 3, 5432, "udp", false},
		tc{"db->web 443 tcp deny (asymmetric)", nil, 3, 2, 443, "tcp", false},
		tc{"bob->alice 443 deny", nil, 1, 0, 443, "tcp", false},
		tc{"alice->bob 443 deny", nil, 0, 1, 443, "tcp", false},
	)

	// 15-24: Group changes grant & revoke access dynamically.
	cases = append(cases,
		tc{"bob added to engineering->web 443 allow", func(s *policy.Snapshot) { s.Users[1].Groups = append(s.Users[1].Groups, "engineering") }, 1, 2, 443, "tcp", true},
		tc{"bob added to engineering->web 22 deny", func(s *policy.Snapshot) { s.Users[1].Groups = append(s.Users[1].Groups, "engineering") }, 1, 2, 22, "tcp", false},
		tc{"bob added to sre with totp->db 5432 deny (requires passkey)", func(s *policy.Snapshot) { s.Users[1].Groups = append(s.Users[1].Groups, "sre") }, 1, 3, 5432, "tcp", false},
		tc{"bob added to sre with passkey->db 5432 allow", func(s *policy.Snapshot) {
			s.Users[1].Groups = append(s.Users[1].Groups, "sre")
			s.Nodes[1].Session.MFAMethod = "passkey"
		}, 1, 3, 5432, "tcp", true},
		tc{"alice removed from engineering->web 443 deny", func(s *policy.Snapshot) { s.Users[0].Groups = []string{"sre"} }, 0, 2, 443, "tcp", false},
		tc{"alice removed from sre->db 5432 deny", func(s *policy.Snapshot) { s.Users[0].Groups = []string{"engineering"} }, 0, 3, 5432, "tcp", false},
		tc{"alice suspended->web 443 deny", func(s *policy.Snapshot) { s.Users[0].Status = "suspended" }, 0, 2, 443, "tcp", false},
		tc{"alice suspended->db 5432 deny", func(s *policy.Snapshot) { s.Users[0].Status = "suspended" }, 0, 3, 5432, "tcp", false},
		tc{"alice deleted->web 443 deny", func(s *policy.Snapshot) { s.Users[0].Status = "deleted" }, 0, 2, 443, "tcp", false},
		tc{"bob tag-only node ignores user groups", func(s *policy.Snapshot) { s.Nodes[1].UserID = nil; s.Nodes[1].Tags = []string{"web-prod"} }, 1, 3, 5432, "tcp", true},
	)

	// 25-36: Posture, risk score, MFA age, session expiry, isolation, revocation.
	cases = append(cases,
		tc{"unmanaged device->web deny", func(s *policy.Snapshot) { s.Nodes[0].Posture.Managed = false }, 0, 2, 443, "tcp", false},
		tc{"unencrypted disk->web deny", func(s *policy.Snapshot) { s.Nodes[0].Posture.DiskEncrypted = false }, 0, 2, 443, "tcp", false},
		tc{"risk score 69->web allow", func(s *policy.Snapshot) { s.Nodes[0].RiskScore = 69 }, 0, 2, 443, "tcp", true},
		tc{"risk score 70->web deny", func(s *policy.Snapshot) { s.Nodes[0].RiskScore = 70 }, 0, 2, 443, "tcp", false},
		tc{"risk score 100->web deny", func(s *policy.Snapshot) { s.Nodes[0].RiskScore = 100 }, 0, 2, 443, "tcp", false},
		tc{"mfa age 479m->web allow", func(s *policy.Snapshot) { s.Nodes[0].Session.MFAAt = now.Add(-479 * time.Minute) }, 0, 2, 443, "tcp", true},
		tc{"mfa age 480m->web deny", func(s *policy.Snapshot) { s.Nodes[0].Session.MFAAt = now.Add(-480 * time.Minute) }, 0, 2, 443, "tcp", false},
		tc{"expired session->web deny", func(s *policy.Snapshot) { s.Nodes[0].Session.ExpiresAt = now.Add(-time.Second) }, 0, 2, 443, "tcp", false},
		tc{"inactive session->web deny", func(s *policy.Snapshot) { s.Nodes[0].Session.Active = false }, 0, 2, 443, "tcp", false},
		tc{"revoked session->web deny", func(s *policy.Snapshot) { s.Nodes[0].Session.Revoked = true }, 0, 2, 443, "tcp", false},
		tc{"isolated source->web deny", func(s *policy.Snapshot) { s.Nodes[0].Isolated = true }, 0, 2, 443, "tcp", false},
		tc{"isolated dest->alice deny", func(s *policy.Snapshot) { s.Nodes[2].Isolated = true }, 0, 2, 443, "tcp", false},
	)

	// 37-46: Tag-to-tag & forbid rules & report-only mode & disabled policies.
	cases = append(cases,
		tc{"revoked node src->db deny", func(s *policy.Snapshot) { s.Nodes[2].Status = "revoked" }, 2, 3, 5432, "tcp", false},
		tc{"revoked node dst->deny", func(s *policy.Snapshot) { s.Nodes[3].Status = "revoked" }, 2, 3, 5432, "tcp", false},
		tc{"tag removed from web-prod->db deny", func(s *policy.Snapshot) { s.Nodes[2].Tags = nil }, 2, 3, 5432, "tcp", false},
		tc{"tag removed from db-prod->web deny", func(s *policy.Snapshot) { s.Nodes[3].Tags = nil }, 2, 3, 5432, "tcp", false},
		tc{"policy disabled->deny", func(s *policy.Snapshot) { s.Policies[2].Enabled = false }, 2, 3, 5432, "tcp", false},
		tc{"report-only policy does not allow traffic", func(s *policy.Snapshot) { s.Policies[2].Mode = "report-only" }, 2, 3, 5432, "tcp", false},
		tc{"explicit forbid overrides permit", func(s *policy.Snapshot) {
			s.Policies = append(s.Policies, policy.PolicyInput{
				ID: uuid.New(), Name: "forbid-alice", Enabled: true, Mode: "enforce",
				CedarText: `forbid (principal == User::"alice@acme.com", action == Action::"connect", resource in Tag::"web-prod");`,
			})
		}, 0, 2, 443, "tcp", false},
		tc{"forbid does not affect other resources", func(s *policy.Snapshot) {
			s.Policies = append(s.Policies, policy.PolicyInput{
				ID: uuid.New(), Name: "forbid-alice-web", Enabled: true, Mode: "enforce",
				CedarText: `forbid (principal == User::"alice@acme.com", action == Action::"connect", resource in Tag::"web-prod");`,
			})
		}, 0, 3, 5432, "tcp", true},
		tc{"no policies->default deny all", func(s *policy.Snapshot) { s.Policies = nil }, 0, 2, 443, "tcp", false},
		tc{"no policies tag->tag->default deny", func(s *policy.Snapshot) { s.Policies = nil }, 2, 3, 5432, "tcp", false},
	)

	// 47-55: Port-by-port verification across multiple ports on web->db and eng->web.
	for _, p := range []uint16{21, 23, 25, 53, 80, 110, 445, 3306, 6379} {
		port := p
		cases = append(cases, tc{
			name:      fmt.Sprintf("web->db port %d tcp deny", port),
			mutate:    func(s *policy.Snapshot) { s.Policies[2].Ports = append(s.Policies[2].Ports, port) },
			srcNode:   2,
			dstNode:   3,
			port:      port,
			proto:     "tcp",
			wantAllow: false,
		})
	}

	if len(cases) < 50 {
		t.Fatalf("expected at least 50 cases, got %d", len(cases))
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			snap, _, _, _, _, _ := baseSnapshot(now)
			if c.mutate != nil {
				c.mutate(&snap)
			}
			out, err := policy.Compile(snap)
			if err != nil {
				t.Fatalf("Compile failed: %v", err)
			}
			src := snap.Nodes[c.srcNode]
			dst := snap.Nodes[c.dstNode]
			art := out.Nodes[dst.ID]

			got := false
			for _, r := range art.PacketFilter {
				if r.Protocol != c.proto {
					continue
				}
				srcHit := false
				for _, pfx := range r.SrcPrefixes {
					if pfx.Contains(src.OverlayIP) {
						srcHit = true
					}
				}
				if !srcHit {
					continue
				}
				for _, pt := range r.DstPorts {
					if pt == c.port {
						got = true
					}
				}
			}
			if got != c.wantAllow {
				t.Fatalf("got allow=%v, want %v", got, c.wantAllow)
			}
		})
	}
}

func TestDeterministicOutputNoUnauthorizedPeerKeysAndManagerFailClosed(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	snap, aliceNode, bobNode, webNode, dbNode, aliceID := baseSnapshot(now)

	out1, err := policy.Compile(snap)
	if err != nil {
		t.Fatalf("Compile 1: %v", err)
	}
	out2, err := policy.Compile(snap)
	if err != nil {
		t.Fatalf("Compile 2: %v", err)
	}

	b1, err := json.Marshal(out1.Nodes)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := json.Marshal(out2.Nodes)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatal("two Compile runs on identical snapshot were not byte-identical")
	}

	// Bob has no access to any node -> Bob's peer list must be empty (receives zero peer keys).
	if got := len(out1.Nodes[bobNode].Peers); got != 0 {
		t.Fatalf("bob with zero access received %d peer keys", got)
	}
	// Alice reaches web and db -> sees web and db, does NOT see Bob.
	for _, p := range out1.Nodes[aliceNode].Peers {
		if p.NodeID == bobNode {
			t.Fatal("alice received unauthorized peer bob's key")
		}
	}
	_ = webNode
	_ = dbNode

	// Reverse index identifies affected nodes when Alice's user changes.
	affected := out1.Index.AffectedNodes("user:" + aliceID.String())
	if len(affected) != 1 || affected[0] != aliceNode {
		t.Fatalf("unexpected reverse index affected nodes: %v", affected)
	}

	// CompilerManager preserves last-good output and raises alert on Cedar syntax error.
	alerts := 0
	mgr := policy.NewCompilerManager(func(_ uuid.UUID, _ error) { alerts++ })
	good, err := mgr.CompileTenant(snap)
	if err != nil {
		t.Fatal(err)
	}
	badSnap := snap
	badSnap.Policies = append(badSnap.Policies, policy.PolicyInput{
		ID: uuid.New(), Name: "broken", Enabled: true, Mode: "enforce", CedarText: `permit ( broken syntax`,
	})
	fallback, err := mgr.CompileTenant(badSnap)
	if !errors.Is(err, policy.ErrCompileFailed) {
		t.Fatalf("expected ErrCompileFailed, got %v", err)
	}
	if alerts != 1 {
		t.Fatalf("expected 1 alert, got %d", alerts)
	}
	if len(fallback.Nodes[aliceNode].Peers) != len(good.Nodes[aliceNode].Peers) {
		t.Fatal("expected CompilerManager to preserve last-good output on error")
	}

	// Policy tests block saving on failing assertion.
	_, err = policy.RunPolicyTests(snap, []policy.PolicyTestCase{
		{Name: "bob must not reach web", Source: "bob-laptop", Destination: "web-prod-1", Port: 443, Protocol: "tcp", Expect: "deny"},
		{Name: "alice reaches db", Source: "alice-laptop", Destination: "db-prod-1", Port: 5432, Protocol: "tcp", Expect: "allow"},
	})
	if err != nil {
		t.Fatalf("expected passing policy tests, got %v", err)
	}
	failures, err := policy.RunPolicyTests(snap, []policy.PolicyTestCase{
		{Name: "bob must reach web (should fail)", Source: "bob-laptop", Destination: "web-prod-1", Port: 443, Protocol: "tcp", Expect: "allow"},
	})
	if !errors.Is(err, policy.ErrPolicyTestFailed) || len(failures) != 1 {
		t.Fatalf("expected ErrPolicyTestFailed with 1 failure, got err=%v failures=%d", err, len(failures))
	}
}
