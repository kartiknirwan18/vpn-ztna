package identity_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/identity"
	"github.com/vpn-ztna/vpn-ztna/internal/store"
)

func newTestEnrolInput(t *testing.T, token, hostname string) identity.EnrolInput {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	var wgPub [32]byte
	if _, err := rand.Read(wgPub[:]); err != nil {
		t.Fatalf("generate wg key: %v", err)
	}
	payload := identity.BuildEnrolSignPayload(token, wgPub[:], hostname)
	sig := ed25519.Sign(priv, payload)
	return identity.EnrolInput{
		Token:          token,
		IdentityPubKey: pub,
		WGPubKey:       wgPub[:],
		Hostname:       hostname,
		OS:             "linux",
		Signature:      sig,
	}
}

func TestEnrolmentDenyCasesFirst(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	clk := clock.NewFake(time.Unix(1700000000, 0).UTC())
	svc := identity.NewService(st, clk, slog.Default(), nil)

	tenantID := uuid.New()
	if _, err := svc.ProvisionTenant(ctx, identity.CreateTenantParams{
		TenantID:      tenantID,
		Name:          "acme",
		OverlayCIDR:   netip.MustParsePrefix("100.64.0.0/24"),
		OverlayCIDRv6: netip.MustParsePrefix("fd00:100::/64"),
		DNSDomain:     "acme.ztna.local",
	}); err != nil {
		t.Fatalf("provision tenant: %v", err)
	}

	// 1. Invalid / fabricated token is denied.
	if _, err := svc.EnrolByToken(ctx, newTestEnrolInput(t, "bad-token", "web-1")); !errors.Is(err, identity.ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for bogus token, got %v", err)
	}

	// 2. Expired token is denied.
	expiredTok, err := svc.CreateEnrolmentToken(ctx, identity.CreateTokenParams{
		TenantID: tenantID,
		Tags:     []string{"tag:web"},
		TTL:      time.Minute,
	})
	if err != nil {
		t.Fatalf("create expired token: %v", err)
	}
	clk.Advance(2 * time.Minute)
	if _, err := svc.EnrolByToken(ctx, newTestEnrolInput(t, expiredTok.Value, "web-1")); !errors.Is(err, identity.ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for expired token, got %v", err)
	}

	// 3. Invalid signature is denied without consuming the single-use token.
	validTok, err := svc.CreateEnrolmentToken(ctx, identity.CreateTokenParams{
		TenantID: tenantID,
		Tags:     []string{"tag:web"},
		TTL:      time.Hour,
	})
	if err != nil {
		t.Fatalf("create valid token: %v", err)
	}
	badSig := newTestEnrolInput(t, validTok.Value, "web-1")
	badSig.Signature[0] ^= 0xff
	if _, err := svc.EnrolByToken(ctx, badSig); !errors.Is(err, identity.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}

	// 4. Single-use token succeeds once, and second use is refused.
	res, err := svc.EnrolByToken(ctx, newTestEnrolInput(t, validTok.Value, "web-01.corp"))
	if err != nil {
		t.Fatalf("first enrolment failed: %v", err)
	}
	if res.Node.Name != "web-01" {
		t.Fatalf("expected sanitized name web-01, got %q", res.Node.Name)
	}

	// Verify certificate parses and carries SPIFFE tenant/node identity.
	block, _ := pem.Decode(res.DeviceCertPEM)
	if block == nil {
		t.Fatal("failed to decode device cert PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse device cert: %v", err)
	}
	gotTID, gotNID, err := identity.ParseDeviceIdentity(cert)
	if err != nil || gotTID != tenantID || gotNID != res.Node.ID {
		t.Fatalf("unexpected cert identity: tid=%s nid=%s err=%v", gotTID, gotNID, err)
	}

	if _, err := svc.EnrolByToken(ctx, newTestEnrolInput(t, validTok.Value, "web-02")); !errors.Is(err, identity.ErrInvalidToken) {
		t.Fatalf("expected second use of single-use token to fail with ErrInvalidToken, got %v", err)
	}
}

func TestConcurrentEnrolmentsNeverCollideOnIPOrName(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	clk := clock.NewFake(time.Unix(1700000000, 0).UTC())
	svc := identity.NewService(st, clk, slog.Default(), nil)

	tenantID := uuid.New()
	if _, err := svc.ProvisionTenant(ctx, identity.CreateTenantParams{
		TenantID:      tenantID,
		Name:          "conc",
		OverlayCIDR:   netip.MustParsePrefix("100.64.0.0/24"),
		OverlayCIDRv6: netip.MustParsePrefix("fd00:200::/64"),
		DNSDomain:     "conc.ztna.local",
	}); err != nil {
		t.Fatalf("provision tenant: %v", err)
	}

	tok, err := svc.CreateEnrolmentToken(ctx, identity.CreateTokenParams{
		TenantID: tenantID,
		Tags:     []string{"tag:worker"},
		Reusable: true,
		MaxUses:  20,
		TTL:      time.Hour,
	})
	if err != nil {
		t.Fatalf("create reusable token: %v", err)
	}

	const n = 12
	var wg sync.WaitGroup
	results := make(chan identity.EnrolResult, n)
	errs := make(chan error, n)

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := svc.EnrolByToken(ctx, newTestEnrolInput(t, tok.Value, "worker"))
			if err != nil {
				errs <- err
				return
			}
			results <- res
		}()
	}
	wg.Wait()
	close(results)
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent enrolment error: %v", err)
	}

	seenV4 := make(map[netip.Addr]bool)
	seenV6 := make(map[netip.Addr]bool)
	seenNames := make(map[string]bool)
	count := 0
	for r := range results {
		count++
		if seenV4[r.Node.OverlayIP] {
			t.Fatalf("duplicate IPv4 allocated: %s", r.Node.OverlayIP)
		}
		if seenV6[r.Node.OverlayIPv6] {
			t.Fatalf("duplicate IPv6 allocated: %s", r.Node.OverlayIPv6)
		}
		if seenNames[r.Node.Name] {
			t.Fatalf("duplicate DNS name allocated: %s", r.Node.Name)
		}
		seenV4[r.Node.OverlayIP] = true
		seenV6[r.Node.OverlayIPv6] = true
		seenNames[r.Node.Name] = true
	}
	if count != n {
		t.Fatalf("expected %d enrolled nodes, got %d", n, count)
	}
}
