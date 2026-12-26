package store_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vpn-ztna/vpn-ztna/internal/store"
)

func TestWithTenantRejectsNilTenant(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()

	err := st.WithTenant(ctx, uuid.Nil, func(ctx context.Context, tx store.TenantStore) error {
		return nil
	})
	if !errors.Is(err, store.ErrInvalidTenant) {
		t.Fatalf("expected ErrInvalidTenant, got %v", err)
	}
}

func TestMemoryStoreTenantIsolationAndAuditChain(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()

	tenantA := uuid.New()
	tenantB := uuid.New()
	now := time.Unix(1700000000, 0).UTC()

	// Seed tenant A and tenant B.
	for _, tc := range []struct {
		id     uuid.UUID
		domain string
	}{
		{tenantA, "a.ztna.local"},
		{tenantB, "b.ztna.local"},
	} {
		if err := st.WithTenant(ctx, tc.id, func(ctx context.Context, tx store.TenantStore) error {
			_, err := tx.CreateTenant(ctx, store.CreateTenantParams{
				Name:          tc.domain,
				OverlayCIDR:   netip.MustParsePrefix("100.64.0.0/24"),
				OverlayCIDRv6: netip.MustParsePrefix("fd00:100::/64"),
				DNSDomain:     tc.domain,
			})
			return err
		}); err != nil {
			t.Fatalf("create tenant %s: %v", tc.id, err)
		}
	}

	var nodeB uuid.UUID
	var tokenB uuid.UUID
	if err := st.WithTenant(ctx, tenantB, func(ctx context.Context, tx store.TenantStore) error {
		tok, err := tx.CreateEnrolmentToken(ctx, store.CreateEnrolmentTokenParams{
			ID:        uuid.New(),
			Hash:      []byte("hash-b"),
			Tags:      []string{"tag:db"},
			ExpiresAt: now.Add(time.Hour),
			CreatedAt: now,
		})
		if err != nil {
			return err
		}
		tokenB = tok.ID

		n, err := tx.CreateNode(ctx, store.CreateNodeParams{
			ID:             uuid.New(),
			Name:           "db-1",
			IdentityPubKey: []byte("id-b"),
			WGPubKey:       []byte("wg-b"),
			OverlayIP:      netip.MustParseAddr("100.64.0.2"),
			OverlayIPv6:    netip.MustParseAddr("fd00:100::2"),
			Status:         "online",
			LastSeen:       now,
		})
		if err != nil {
			return err
		}
		nodeB = n.ID

		if _, err := tx.AppendAuditLog(ctx, store.AppendAuditLogParams{
			Actor:  "admin@b",
			Action: "node.create",
			Target: nodeB.String(),
			At:     now,
		}); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("seed tenant B: %v", err)
	}

	// Verify tenant A cannot read or mutate any of tenant B's rows.
	if err := st.WithTenant(ctx, tenantA, func(ctx context.Context, tx store.TenantStore) error {
		if _, err := tx.GetNode(ctx, nodeB); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("GetNode across tenant: want ErrNotFound, got %v", err)
		}
		if _, err := tx.GetNodeByName(ctx, "db-1"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("GetNodeByName across tenant: want ErrNotFound, got %v", err)
		}
		nodes, err := tx.ListNodes(ctx, uuid.Nil, 50)
		if err != nil {
			return err
		}
		if len(nodes) != 0 {
			t.Fatalf("ListNodes across tenant returned %d rows", len(nodes))
		}
		if _, err := tx.GetEnrolmentTokenByHash(ctx, []byte("hash-b")); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("GetEnrolmentTokenByHash across tenant: want ErrNotFound, got %v", err)
		}
		if _, err := tx.ConsumeEnrolmentToken(ctx, tokenB, now); !errors.Is(err, store.ErrTokenInvalid) {
			t.Fatalf("ConsumeEnrolmentToken across tenant: want ErrTokenInvalid, got %v", err)
		}
		if _, err := tx.UpdateNodeHeartbeat(ctx, nodeB, []string{"1.2.3.4:51820"}, now); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("UpdateNodeHeartbeat across tenant: want ErrNotFound, got %v", err)
		}
		if _, err := tx.MarkNodeOffline(ctx, nodeB); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("MarkNodeOffline across tenant: want ErrNotFound, got %v", err)
		}
		if _, err := tx.UpdateNodeWGKey(ctx, nodeB, []byte("new-wg")); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("UpdateNodeWGKey across tenant: want ErrNotFound, got %v", err)
		}
		audits, err := tx.ListAuditLog(ctx, 0, 50)
		if err != nil {
			return err
		}
		if len(audits) != 0 {
			t.Fatalf("ListAuditLog across tenant returned %d rows", len(audits))
		}
		return nil
	}); err != nil {
		t.Fatalf("tenant A isolation checks: %v", err)
	}
}
