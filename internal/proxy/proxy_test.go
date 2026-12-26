package proxy_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/proxy"
)

func TestWebProxyHeaderStrippingRevocationAndSSHCert(t *testing.T) {
	clk := clock.NewFake(time.Unix(1700000000, 0).UTC())
	var hmacKey [32]byte
	_, _ = rand.Read(hmacKey[:])

	tid := uuid.New()
	uid := uuid.New()
	allowed := true

	srv := proxy.NewServer(clk, hmacKey, func(_ context.Context, _ uuid.UUID, gotUID uuid.UUID, res, _, _ string) (proxy.AuthDecision, error) {
		if gotUID == uid && res == "erp" && allowed {
			return proxy.AuthDecision{Allowed: true}, nil
		}
		return proxy.AuthDecision{Allowed: false, Reason: "denied"}, nil
	})

	var gotUserHeader string
	var gotSpoofHeader string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUserHeader = r.Header.Get("X-ZTNA-User")
		gotSpoofHeader = r.Header.Get("X-Forwarded-User")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)

	handler := srv.WebProxyHandler("erp", upURL)
	cookieVal := srv.MintSessionCookie(proxy.SessionCookiePayload{
		TenantID:  tid,
		UserID:    uid,
		Email:     "alice@acme.com",
		Groups:    []string{"finance"},
		ExpiresAt: clk.Now().Add(time.Hour).Unix(),
	})

	// 1. Unauthenticated request denied.
	req, _ := http.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// 2. Spoofed inbound identity headers are stripped; signed identity is injected.
	req, _ = http.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "ztna_session", Value: cookieVal})
	req.Header.Set("X-Forwarded-User", "spoofed-admin@evil.com")
	req.Header.Set("X-ZTNA-User", "spoofed-admin@evil.com")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || gotUserHeader != "alice@acme.com" || gotSpoofHeader != "" {
		t.Fatalf("unexpected upstream headers: code=%d user=%q spoof=%q", rec.Code, gotUserHeader, gotSpoofHeader)
	}

	// 3. Revocation clears cache immediately and denies next request.
	allowed = false
	srv.ClearUserCache(uid)
	req, _ = http.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "ztna_session", Value: cookieVal})
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 immediately after revocation cache clear, got %d", rec.Code)
	}

	// 4. Short-lived SSH certificate issuance.
	caSigner, err := proxy.GenerateSSHSigner()
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	cert, err := proxy.IssueShortLivedSSHCert(caSigner, sshPub, "alice", clk.Now(), 2*time.Minute)
	if err != nil || cert.ValidPrincipals[0] != "alice" {
		t.Fatalf("IssueShortLivedSSHCert failed: err=%v", err)
	}
}
