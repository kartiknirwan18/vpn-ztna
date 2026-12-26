package api_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vpn-ztna/vpn-ztna/internal/api"
	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/identity"
	"github.com/vpn-ztna/vpn-ztna/internal/store"
)

func TestAPIAuthRBACIdempotencyAndIsolateRelease(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	clk := clock.NewFake(time.Unix(1700000000, 0).UTC())
	idSvc := identity.NewService(st, clk, slog.Default(), nil)

	tenantA := uuid.New()
	tenantB := uuid.New()
	for _, tid := range []uuid.UUID{tenantA, tenantB} {
		if _, err := idSvc.ProvisionTenant(ctx, identity.CreateTenantParams{
			TenantID:      tid,
			Name:          "t-" + tid.String()[:6],
			OverlayCIDR:   netip.MustParsePrefix("100.64.0.0/24"),
			OverlayCIDRv6: netip.MustParsePrefix("fd00:50::/64"),
			DNSDomain:     tid.String()[:6] + ".ztna.local",
		}); err != nil {
			t.Fatal(err)
		}
	}

	var mapNotifications int
	srv := api.NewServer(st, idSvc, nil, clk, slog.Default(), func(tid uuid.UUID) {
		if tid == tenantA {
			mapNotifications++
		}
	})
	srv.RegisterCredential("auditor-a", tenantA, api.RoleAuditor, "tok-auditor-a", 100)
	srv.RegisterCredential("owner-a", tenantA, api.RoleOwner, "tok-owner-a", 100)
	srv.RegisterCredential("owner-b", tenantB, api.RoleOwner, "tok-owner-b", 100)
	h := srv.Handler()

	// 1. Deny: unauthenticated request gets 401 RFC 9457 problem+json.
	req, _ := http.NewRequest(http.MethodGet, "/v1/devices", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", rec.Code)
	}

	// 2. Deny: auditor cannot isolate a device (403 Forbidden).
	req, _ = http.NewRequest(http.MethodPost, "/v1/response/isolate", bytes.NewBufferString(`{"device_id":"`+uuid.NewString()+`"}`))
	req.Header.Set("Authorization", "Bearer tok-auditor-a")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for auditor isolate, got %d", rec.Code)
	}

	// 3. Idempotent enrolment-token creation with owner-a.
	body := `{"tags":["tag:app"],"ttl_hours":12}`
	for i := 0; i < 2; i++ {
		req, _ = http.NewRequest(http.MethodPost, "/v1/enrolment-tokens", bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer tok-owner-a")
		req.Header.Set("Idempotency-Key", "idem-1")
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("expected 201 on create token try %d, got %d (%s)", i, rec.Code, rec.Body.String())
		}
	}

	// Enrol a device in tenant A.
	tokRes, err := idSvc.CreateEnrolmentToken(ctx, identity.CreateTokenParams{TenantID: tenantA, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	var wgPub [32]byte
	_, _ = rand.Read(wgPub[:])
	// Create a node directly via store inside tenantA.
	var nodeID uuid.UUID
	if err := st.WithTenant(ctx, tenantA, func(ctx context.Context, tx store.TenantStore) error {
		n, err := tx.CreateNode(ctx, store.CreateNodeParams{
			ID:             uuid.New(),
			Name:           "app-1",
			IdentityPubKey: []byte("id-key-app-1-0000000000000000000"),
			WGPubKey:       wgPub[:],
			OverlayIP:      netip.MustParseAddr("100.64.0.2"),
			OverlayIPv6:    netip.MustParseAddr("fd00:50::2"),
			Status:         "online",
			LastSeen:       clk.Now(),
		})
		nodeID = n.ID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	_ = tokRes

	// 4. Cross-tenant deny: owner-b cannot isolate tenant A's device (404).
	req, _ = http.NewRequest(http.MethodPost, "/v1/response/isolate", bytes.NewBufferString(`{"device_id":"`+nodeID.String()+`"}`))
	req.Header.Set("Authorization", "Bearer tok-owner-b")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant isolate, got %d", rec.Code)
	}

	// 5. owner-a isolates and releases device, writing audit log & triggering map push.
	req, _ = http.NewRequest(http.MethodPost, "/v1/response/isolate", bytes.NewBufferString(`{"device_id":"`+nodeID.String()+`","reason":"edr alert"}`))
	req.Header.Set("Authorization", "Bearer tok-owner-a")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !srv.IsIsolated(nodeID) {
		t.Fatalf("isolate failed: code=%d isolated=%v", rec.Code, srv.IsIsolated(nodeID))
	}

	req, _ = http.NewRequest(http.MethodPost, "/v1/response/release", bytes.NewBufferString(`{"device_id":"`+nodeID.String()+`"}`))
	req.Header.Set("Authorization", "Bearer tok-owner-a")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || srv.IsIsolated(nodeID) {
		t.Fatalf("release failed: code=%d isolated=%v", rec.Code, srv.IsIsolated(nodeID))
	}

	// 6. Verify audit log recorded actions.
	req, _ = http.NewRequest(http.MethodGet, "/v1/audit", nil)
	req.Header.Set("Authorization", "Bearer tok-auditor-a")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("audit list failed: %d", rec.Code)
	}
	var auditResp struct {
		Items []store.AuditLogEntry `json:"items"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&auditResp); err != nil {
		t.Fatal(err)
	}
	if len(auditResp.Items) < 3 || mapNotifications < 2 {
		t.Fatalf("expected >=3 audit entries and >=2 map pushes, got audits=%d pushes=%d", len(auditResp.Items), mapNotifications)
	}
}
