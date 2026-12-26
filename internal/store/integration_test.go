//go:build integration

package store_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vpn-ztna/vpn-ztna/internal/store"
)

func TestPostgresTenantIsolationAndAuditImmutability(t *testing.T) {
	adminURL := os.Getenv("TEST_DATABASE_URL")
	if adminURL == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	adminPool, err := pgxpool.New(ctx, adminURL)
	if err != nil {
		t.Fatalf("connect admin pool: %v", err)
	}
	defer adminPool.Close()

	if err := store.ApplyMigrations(ctx, adminPool); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	// Build an application connection string using the non-superuser ztna_app role.
	cfg := adminPool.Config().Copy()
	cfg.ConnConfig.User = "ztna_app"
	cfg.ConnConfig.Password = "ztna_app_dev"
	appPool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("connect app pool: %v", err)
	}
	defer appPool.Close()

	pg := store.NewPostgresStore(appPool)
	tenantA := uuid.New()
	tenantB := uuid.New()
	now := time.Now().UTC().Truncate(time.Microsecond)

	for _, tid := range []uuid.UUID{tenantA, tenantB} {
		if err := pg.WithTenant(ctx, tid, func(ctx context.Context, tx store.TenantStore) error {
			_, err := tx.CreateTenant(ctx, store.CreateTenantParams{
				Name:          "tenant-" + tid.String()[:8],
				OverlayCIDR:   netip.MustParsePrefix("100.64.0.0/24"),
				OverlayCIDRv6: netip.MustParsePrefix("fd00:100::/64"),
				DNSDomain:     tid.String()[:8] + ".ztna.internal",
			})
			return err
		}); err != nil {
			t.Fatalf("create tenant %s: %v", tid, err)
		}
	}

	var nodeB uuid.UUID
	var tokenB uuid.UUID
	if err := pg.WithTenant(ctx, tenantB, func(ctx context.Context, tx store.TenantStore) error {
		tok, err := tx.CreateEnrolmentToken(ctx, store.CreateEnrolmentTokenParams{
			ID:        uuid.New(),
			Hash:      []byte("pg-hash-b-" + tenantB.String()),
			Tags:      []string{"tag:api"},
			ExpiresAt: now.Add(time.Hour),
			CreatedAt: now,
		})
		if err != nil {
			return err
		}
		tokenB = tok.ID

		n, err := tx.CreateNode(ctx, store.CreateNodeParams{
			ID:             uuid.New(),
			Name:           "api-b",
			IdentityPubKey: []byte("id-pg-b-" + tenantB.String()),
			WGPubKey:       []byte("wg-pg-b-" + tenantB.String()),
			OverlayIP:      netip.MustParseAddr("100.64.0.10"),
			OverlayIPv6:    netip.MustParseAddr("fd00:100::10"),
			Status:         "online",
			LastSeen:       now,
		})
		if err != nil {
			return err
		}
		nodeB = n.ID

		_, err = tx.AppendAuditLog(ctx, store.AppendAuditLogParams{
			Actor:  "system",
			Action: "node.enrol",
			Target: nodeB.String(),
			At:     now,
		})
		return err
	}); err != nil {
		t.Fatalf("seed tenant B: %v", err)
	}

	// Tenant A must see zero rows and fail to mutate any row belonging to Tenant B.
	if err := pg.WithTenant(ctx, tenantA, func(ctx context.Context, tx store.TenantStore) error {
		if _, err := tx.GetNode(ctx, nodeB); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("cross-tenant GetNode: want ErrNotFound, got %v", err)
		}
		if _, err := tx.ConsumeEnrolmentToken(ctx, tokenB, now); !errors.Is(err, store.ErrTokenInvalid) {
			t.Fatalf("cross-tenant ConsumeEnrolmentToken: want ErrTokenInvalid, got %v", err)
		}
		if _, err := tx.UpdateNodeHeartbeat(ctx, nodeB, []string{"1.1.1.1:51820"}, now); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("cross-tenant UpdateNodeHeartbeat: want ErrNotFound, got %v", err)
		}
		nodes, err := tx.ListNodes(ctx, uuid.Nil, 50)
		if err != nil {
			return err
		}
		if len(nodes) != 0 {
			t.Fatalf("cross-tenant ListNodes returned %d rows", len(nodes))
		}
		audits, err := tx.ListAuditLog(ctx, 0, 50)
		if err != nil {
			return err
		}
		if len(audits) != 0 {
			t.Fatalf("cross-tenant ListAuditLog returned %d rows", len(audits))
		}
		return nil
	}); err != nil {
		t.Fatalf("tenant A assertions: %v", err)
	}

	// Verify ztna_app cannot UPDATE or DELETE audit_log rows.
	conn, err := appPool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire app conn: %v", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, "DELETE FROM audit_log"); err == nil {
		t.Fatal("expected DELETE FROM audit_log as ztna_app to fail, but it succeeded")
	}
	if _, err := conn.Exec(ctx, "UPDATE audit_log SET action = 'tampered'"); err == nil {
		t.Fatal("expected UPDATE audit_log as ztna_app to fail, but it succeeded")
	}
}
