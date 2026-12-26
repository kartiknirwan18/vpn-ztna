// Package proxy implements the clientless identity-aware reverse proxy for HTTP web apps,
// short-lived SSH certificate issuance, and Guacamole RDP gateway session tokens.
package proxy

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/vpn-ztna/vpn-ztna/internal/clock"
)

const maxAuthCacheTTL = 30 * time.Second

var (
	ErrUnauthorized = errors.New("proxy: missing or invalid session cookie")
	ErrForbidden    = errors.New("proxy: policy denied request")
)

// AuthDecision is returned by the per-request policy authorizer.
type AuthDecision struct {
	Allowed bool
	StepUp  bool
	Reason  string
}

// Authorizer evaluates per-request access against the policy engine.
type Authorizer func(ctx context.Context, tenantID, userID uuid.UUID, resource string, method, path string) (AuthDecision, error)

// SessionCookiePayload is signed with HMAC-SHA256.
type SessionCookiePayload struct {
	TenantID  uuid.UUID `json:"tid"`
	UserID    uuid.UUID `json:"uid"`
	Email     string    `json:"email"`
	Groups    []string  `json:"groups"`
	ExpiresAt int64     `json:"exp"`
}

type cachedAuth struct {
	decision  AuthDecision
	expiresAt time.Time
}

// Server provides identity-aware web proxying, SSH CA cert minting, and RDP session authorization.
type Server struct {
	clock      clock.Clock
	hmacKey    [32]byte
	authorizer Authorizer

	mu    sync.Mutex
	cache map[string]cachedAuth // tenant:user:resource -> cached decision (<=30s)
}

// NewServer constructs an access proxy Server.
func NewServer(clk clock.Clock, hmacKey [32]byte, authz Authorizer) *Server {
	if clk == nil {
		clk = clock.System()
	}
	return &Server{
		clock:      clk,
		hmacKey:    hmacKey,
		authorizer: authz,
		cache:      make(map[string]cachedAuth),
	}
}

// MintSessionCookie creates a signed short-lived cookie value for web proxy sessions.
func (s *Server) MintSessionCookie(p SessionCookiePayload) string {
	raw, _ := json.Marshal(p)
	mac := hmac.New(sha256.New, s.hmacKey[:])
	mac.Write(raw)
	sig := mac.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// VerifySessionCookie verifies the HMAC signature and expiration of a session cookie.
func (s *Server) VerifySessionCookie(val string) (SessionCookiePayload, error) {
	b64Payload, b64Sig, ok := strings.Cut(val, ".")
	if !ok {
		return SessionCookiePayload{}, ErrUnauthorized
	}
	raw, err := base64.RawURLEncoding.DecodeString(b64Payload)
	if err != nil {
		return SessionCookiePayload{}, ErrUnauthorized
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(b64Sig)
	if err != nil {
		return SessionCookiePayload{}, ErrUnauthorized
	}
	mac := hmac.New(sha256.New, s.hmacKey[:])
	mac.Write(raw)
	if !hmac.Equal(mac.Sum(nil), gotSig) {
		return SessionCookiePayload{}, ErrUnauthorized
	}
	var p SessionCookiePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return SessionCookiePayload{}, ErrUnauthorized
	}
	if p.ExpiresAt <= s.clock.Now().Unix() {
		return SessionCookiePayload{}, ErrUnauthorized
	}
	return p, nil
}

// ClearUserCache clears cached authorization decisions for userID immediately upon revocation.
func (s *Server) ClearUserCache(userID uuid.UUID) {
	prefix := userID.String() + "|"
	s.mu.Lock()
	for k := range s.cache {
		if strings.Contains(k, "|"+prefix) {
			delete(s.cache, k)
		}
	}
	s.mu.Unlock()
}

// WebProxyHandler returns an HTTP reverse proxy for upstream that authorizes every request,
// strips all inbound identity headers, and injects signed identity headers.
func (s *Server) WebProxyHandler(resourceName string, upstream *url.URL) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Always strip untrusted client identity headers first.
		stripIdentityHeaders(r.Header)

		cookie, err := r.Cookie("ztna_session")
		if err != nil {
			http.Error(w, ErrUnauthorized.Error(), http.StatusUnauthorized)
			return
		}
		sess, err := s.VerifySessionCookie(cookie.Value)
		if err != nil {
			http.Error(w, ErrUnauthorized.Error(), http.StatusUnauthorized)
			return
		}

		dec, err := s.authorizeCached(r.Context(), sess.TenantID, sess.UserID, resourceName, r.Method, r.URL.Path)
		if err != nil || !dec.Allowed {
			http.Error(w, ErrForbidden.Error(), http.StatusForbidden)
			return
		}

		// Sign identity assertion header for the upstream app.
		assertion := s.MintSessionCookie(sess)
		rp := &httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(upstream)
				stripIdentityHeaders(pr.Out.Header)
				pr.Out.Header.Set("X-ZTNA-User", sess.Email)
				pr.Out.Header.Set("X-ZTNA-Groups", strings.Join(sess.Groups, ","))
				pr.Out.Header.Set("X-ZTNA-Tenant", sess.TenantID.String())
				pr.Out.Header.Set("X-ZTNA-Assertion", assertion)
			},
		}
		rp.ServeHTTP(w, r)
	})
}

func (s *Server) authorizeCached(ctx context.Context, tenantID, userID uuid.UUID, resource, method, path string) (AuthDecision, error) {
	key := tenantID.String() + "|" + userID.String() + "|" + resource
	now := s.clock.Now()

	s.mu.Lock()
	c, ok := s.cache[key]
	s.mu.Unlock()
	if ok && c.expiresAt.After(now) {
		return c.decision, nil
	}

	if s.authorizer == nil {
		return AuthDecision{Allowed: false, Reason: "no authorizer configured"}, ErrForbidden
	}
	dec, err := s.authorizer(ctx, tenantID, userID, resource, method, path)
	if err != nil {
		return AuthDecision{Allowed: false}, err
	}
	if dec.Allowed {
		s.mu.Lock()
		s.cache[key] = cachedAuth{decision: dec, expiresAt: now.Add(maxAuthCacheTTL)}
		s.mu.Unlock()
	}
	return dec, nil
}

// IssueShortLivedSSHCert signs an ephemeral OpenSSH user certificate valid for ttl (<= 5m).
func IssueShortLivedSSHCert(caSigner ssh.Signer, userPub ssh.PublicKey, principal string, now time.Time, ttl time.Duration) (*ssh.Certificate, error) {
	if ttl <= 0 || ttl > 5*time.Minute {
		ttl = 2 * time.Minute
	}
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	cert := &ssh.Certificate{
		Nonce:           nonce[:],
		Key:             userPub,
		Serial:          uint64(now.UnixNano()),
		CertType:        ssh.UserCert,
		KeyId:           principal,
		ValidPrincipals: []string{principal},
		ValidAfter:      uint64(max(now.Add(-30*time.Second).Unix(), 0)), // #nosec G115 -- clamped >= 0
		ValidBefore:     uint64(max(now.Add(ttl).Unix(), 0)),             // #nosec G115 -- clamped >= 0
		Permissions: ssh.Permissions{
			Extensions: map[string]string{
				"permit-pty":             "",
				"permit-user-rc":         "",
				"permit-port-forwarding": "",
			},
		},
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		return nil, err
	}
	return cert, nil
}

// GenerateSSHSigner creates an Ed25519 SSH CA signer.
func GenerateSSHSigner() (ssh.Signer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(priv)
}

func stripIdentityHeaders(h http.Header) {
	for _, k := range []string{
		"X-ZTNA-User",
		"X-ZTNA-Groups",
		"X-ZTNA-Tenant",
		"X-ZTNA-Assertion",
		"X-Forwarded-User",
		"X-Forwarded-Email",
		"Remote-User",
	} {
		h.Del(k)
	}
}
