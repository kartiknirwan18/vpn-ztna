package identity_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/identity"
	"github.com/vpn-ztna/vpn-ztna/internal/store"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newInMemoryHTTPClient(h http.Handler) *http.Client {
	return &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec.Result(), nil
		}),
	}
}

func TestOIDCPKCESignInExpiryAndTamperedTokenDenied(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	clk := clock.NewFake(time.Unix(1700000000, 0).UTC())
	svc := identity.NewService(st, clk, slog.Default(), nil)

	tid := uuid.New()
	if _, err := svc.ProvisionTenant(ctx, identity.CreateTenantParams{
		TenantID:      tid,
		Name:          "oidc-tenant",
		OverlayCIDR:   netip.MustParsePrefix("100.64.0.0/24"),
		OverlayCIDRv6: netip.MustParsePrefix("fd00:40::/64"),
		DNSDomain:     "oidc.ztna.local",
	}); err != nil {
		t.Fatal(err)
	}

	idp, err := identity.NewTestOIDCProvider("https://idp.test", "ztna-client", clk)
	if err != nil {
		t.Fatal(err)
	}
	httpClient := newInMemoryHTTPClient(idp.Handler())

	recompiles := 0
	mgr := identity.NewOIDCManager(st, clk, slog.Default(), func(tenantID uuid.UUID) {
		if tenantID == tid {
			recompiles++
		}
	})
	mgr.ConfigureProvider(identity.OIDCProviderConfig{
		TenantID:   tid,
		Issuer:     "https://idp.test",
		ClientID:   "ztna-client",
		HTTPClient: httpClient,
	})

	nodeID := uuid.New()

	// 1. Deny tampered ID token.
	validRaw, err := idp.SignIDToken("u1", "alice@acme.com", []string{"engineering"}, "n1", clk.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(validRaw, ".")
	tamperedRaw := parts[0] + "." + parts[1] + ".AAAA"
	if _, err := mgr.BindRawIDToken(ctx, tid, tamperedRaw, "n1", nodeID, time.Hour); !errors.Is(err, identity.ErrIDTokenInvalid) {
		t.Fatalf("expected ErrIDTokenInvalid for tampered token, got %v", err)
	}

	// 2. Deny expired ID token.
	expiredRaw, err := idp.SignIDToken("u1", "alice@acme.com", []string{"engineering"}, "n2", clk.Now().Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.BindRawIDToken(ctx, tid, expiredRaw, "n2", nodeID, time.Hour); !errors.Is(err, identity.ErrIDTokenInvalid) {
		t.Fatalf("expected ErrIDTokenInvalid for expired token, got %v", err)
	}

	// 3. Full PKCE Authorization Code flow against TestOIDCProvider.
	redirectURI := "http://127.0.0.1:44444/callback"
	authURL, state, err := mgr.StartAuth(ctx, tid, redirectURI)
	if err != nil {
		t.Fatalf("StartAuth: %v", err)
	}
	req, _ := http.NewRequest(http.MethodGet, authURL+"&login_hint=alice@acme.com&groups=engineering,sre", nil)
	rec := httptest.NewRecorder()
	idp.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect from authorize, got %d", rec.Code)
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	code := loc.Query().Get("code")
	if code == "" || loc.Query().Get("state") != state {
		t.Fatalf("missing code/state in callback: %s", loc.String())
	}

	sess, err := mgr.CompleteAuth(ctx, state, code, nodeID, 15*time.Minute)
	if err != nil {
		t.Fatalf("CompleteAuth: %v", err)
	}
	if sess.Email != "alice@acme.com" || len(sess.Groups) != 2 {
		t.Fatalf("unexpected session: %+v", sess)
	}
	if _, ok := mgr.ActiveSessionForNode(nodeID); !ok {
		t.Fatal("expected active session for node")
	}

	// 4. Advancing clock past session expiry clears active session on sweep.
	clk.Advance(16 * time.Minute)
	expired := mgr.SweepExpiredSessions(ctx, tid)
	if expired != 1 {
		t.Fatalf("expected 1 expired session swept, got %d", expired)
	}
	if _, ok := mgr.ActiveSessionForNode(nodeID); ok {
		t.Fatal("expected session to be inactive after expiry")
	}
	if recompiles < 2 {
		t.Fatalf("expected >=2 recompile triggers (login + expiry), got %d", recompiles)
	}
}
