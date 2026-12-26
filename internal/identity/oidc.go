package identity

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"golang.org/x/oauth2"

	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/policy"
	"github.com/vpn-ztna/vpn-ztna/internal/store"
)

var (
	ErrOIDCStateInvalid   = errors.New("identity: invalid or expired OIDC state")
	ErrIDTokenInvalid     = errors.New("identity: invalid, tampered, or expired ID token")
	ErrSessionExpired     = errors.New("identity: user session expired or revoked")
	ErrOIDCExchangeFailed = errors.New("identity: OIDC authorization code exchange failed")
)

const defaultSessionTTL = 12 * time.Hour

// OIDCProviderConfig holds the tenant's external or built-in OIDC issuer config.
type OIDCProviderConfig struct {
	TenantID     uuid.UUID
	Issuer       string
	ClientID     string
	ClientSecret string
	Scopes       []string
	HTTPClient   *http.Client
}

// PendingOIDCAuth stores PKCE verifier and nonce for an in-flight browser login.
type PendingOIDCAuth struct {
	TenantID     uuid.UUID
	State        string
	Nonce        string
	CodeVerifier string
	RedirectURI  string
	CreatedAt    time.Time
}

// UserSession represents an active authenticated user session bound to a node.
type UserSession struct {
	ID        uuid.UUID
	TenantID  uuid.UUID
	NodeID    uuid.UUID
	UserID    uuid.UUID
	Email     string
	Groups    []string
	MFAMethod string
	MFAAt     time.Time
	StartedAt time.Time
	ExpiresAt time.Time
	RevokedAt *time.Time
}

// OIDCManager handles OIDC Authorization Code Flow with PKCE and session lifecycle.
type OIDCManager struct {
	store     store.Store
	clock     clock.Clock
	logger    *slog.Logger
	mu        sync.Mutex
	providers map[uuid.UUID]OIDCProviderConfig
	pending   map[string]PendingOIDCAuth
	sessions  map[uuid.UUID]UserSession // nodeID -> latest user session
	users     map[uuid.UUID]policy.UserInput
	onChange  func(tenantID uuid.UUID)
}

// NewOIDCManager creates an OIDCManager.
func NewOIDCManager(st store.Store, clk clock.Clock, logger *slog.Logger, onChange func(tenantID uuid.UUID)) *OIDCManager {
	if clk == nil {
		clk = clock.System()
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &OIDCManager{
		store:     st,
		clock:     clk,
		logger:    logger,
		providers: make(map[uuid.UUID]OIDCProviderConfig),
		pending:   make(map[string]PendingOIDCAuth),
		sessions:  make(map[uuid.UUID]UserSession),
		users:     make(map[uuid.UUID]policy.UserInput),
		onChange:  onChange,
	}
}

// ConfigureProvider registers or updates the OIDC issuer config for a tenant.
func (m *OIDCManager) ConfigureProvider(cfg OIDCProviderConfig) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{oidc.ScopeOpenID, "profile", "email", "groups"}
	}
	m.providers[cfg.TenantID] = cfg
}

// StartAuth generates PKCE S256 verifier/challenge, state, and nonce, returning the browser auth URL.
func (m *OIDCManager) StartAuth(ctx context.Context, tenantID uuid.UUID, redirectURI string) (authURL string, state string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	m.mu.Lock()
	cfg, ok := m.providers[tenantID]
	m.mu.Unlock()
	if !ok {
		return "", "", fmt.Errorf("identity: no OIDC provider configured for tenant %s", tenantID)
	}

	providerCtx := ctx
	if cfg.HTTPClient != nil {
		providerCtx = oidc.ClientContext(ctx, cfg.HTTPClient)
	}
	provider, err := oidc.NewProvider(providerCtx, cfg.Issuer)
	if err != nil {
		return "", "", fmt.Errorf("identity: discover OIDC provider: %w", err)
	}

	state, err = randomBase64URL(24)
	if err != nil {
		return "", "", err
	}
	nonce, err := randomBase64URL(24)
	if err != nil {
		return "", "", err
	}
	verifier, err := randomBase64URL(32)
	if err != nil {
		return "", "", err
	}
	challenge := pkceS256(verifier)

	m.mu.Lock()
	m.pending[state] = PendingOIDCAuth{
		TenantID:     tenantID,
		State:        state,
		Nonce:        nonce,
		CodeVerifier: verifier,
		RedirectURI:  redirectURI,
		CreatedAt:    m.clock.Now(),
	}
	m.mu.Unlock()

	oauthCfg := oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  redirectURI,
		Scopes:       cfg.Scopes,
	}
	urlStr := oauthCfg.AuthCodeURL(
		state,
		oauth2.SetAuthURLParam("nonce", nonce),
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)
	return urlStr, state, nil
}

// CompleteAuth exchanges the authorization code with PKCE verifier, validates the ID token,
// maps user and groups, binds the session to nodeID, and triggers policy recompile.
func (m *OIDCManager) CompleteAuth(ctx context.Context, state, code string, nodeID uuid.UUID, sessionTTL time.Duration) (UserSession, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	m.mu.Lock()
	pending, ok := m.pending[state]
	if ok {
		delete(m.pending, state)
	}
	cfg, hasCfg := m.providers[pending.TenantID]
	m.mu.Unlock()

	if !ok || !hasCfg || m.clock.Since(pending.CreatedAt) > 10*time.Minute {
		return UserSession{}, ErrOIDCStateInvalid
	}

	oidcCtx := ctx
	if cfg.HTTPClient != nil {
		oidcCtx = oidc.ClientContext(ctx, cfg.HTTPClient)
	}
	provider, err := oidc.NewProvider(oidcCtx, cfg.Issuer)
	if err != nil {
		return UserSession{}, fmt.Errorf("%w: %w", ErrOIDCExchangeFailed, err)
	}

	oauthCfg := oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  pending.RedirectURI,
		Scopes:       cfg.Scopes,
	}
	tok, err := oauthCfg.Exchange(oidcCtx, code, oauth2.SetAuthURLParam("code_verifier", pending.CodeVerifier))
	if err != nil {
		return UserSession{}, fmt.Errorf("%w: %w", ErrOIDCExchangeFailed, err)
	}

	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return UserSession{}, ErrIDTokenInvalid
	}

	return m.BindRawIDToken(ctx, pending.TenantID, rawIDToken, pending.Nonce, nodeID, sessionTTL)
}

// BindRawIDToken validates a raw OIDC ID token against the tenant's provider JWKS
// and creates an active user session on nodeID.
func (m *OIDCManager) BindRawIDToken(ctx context.Context, tenantID uuid.UUID, rawIDToken, expectedNonce string, nodeID uuid.UUID, sessionTTL time.Duration) (UserSession, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	m.mu.Lock()
	cfg, hasCfg := m.providers[tenantID]
	m.mu.Unlock()
	if !hasCfg {
		return UserSession{}, ErrIDTokenInvalid
	}

	oidcCtx := ctx
	if cfg.HTTPClient != nil {
		oidcCtx = oidc.ClientContext(ctx, cfg.HTTPClient)
	}
	provider, err := oidc.NewProvider(oidcCtx, cfg.Issuer)
	if err != nil {
		return UserSession{}, ErrIDTokenInvalid
	}

	verifier := provider.Verifier(&oidc.Config{
		ClientID: cfg.ClientID,
		Now:      m.clock.Now,
	})
	idTok, err := verifier.Verify(oidcCtx, rawIDToken)
	if err != nil {
		return UserSession{}, fmt.Errorf("%w: %w", ErrIDTokenInvalid, err)
	}
	if expectedNonce != "" && idTok.Nonce != expectedNonce {
		return UserSession{}, ErrIDTokenInvalid
	}

	var claims struct {
		Email     string   `json:"email"`
		Groups    []string `json:"groups"`
		MFAMethod string   `json:"mfa_method"`
		AMR       []string `json:"amr"`
	}
	if err := idTok.Claims(&claims); err != nil || claims.Email == "" {
		return UserSession{}, ErrIDTokenInvalid
	}

	mfaMethod := claims.MFAMethod
	if mfaMethod == "" {
		if slices.Contains(claims.AMR, "hwk") || slices.Contains(claims.AMR, "webauthn") {
			mfaMethod = "passkey"
		} else {
			mfaMethod = "external"
		}
	}

	now := m.clock.Now()
	if sessionTTL <= 0 {
		sessionTTL = defaultSessionTTL
	}
	userID := uuid.NewSHA1(uuid.NameSpaceOID, []byte(tenantID.String()+":"+idTok.Subject))

	sess := UserSession{
		ID:        uuid.New(),
		TenantID:  tenantID,
		NodeID:    nodeID,
		UserID:    userID,
		Email:     claims.Email,
		Groups:    slices.Clone(claims.Groups),
		MFAMethod: mfaMethod,
		MFAAt:     now,
		StartedAt: now,
		ExpiresAt: now.Add(sessionTTL),
	}

	if err := m.store.WithTenant(ctx, tenantID, func(ctx context.Context, tx store.TenantStore) error {
		diff, _ := json.Marshal(map[string]any{
			"user_email": claims.Email,
			"groups":     claims.Groups,
			"mfa_method": mfaMethod,
			"node_id":    nodeID.String(),
		})
		if _, err := tx.AppendAuditLog(ctx, store.AppendAuditLogParams{
			Actor:  claims.Email,
			Action: "session.start",
			Target: nodeID.String(),
			Diff:   diff,
			At:     now,
		}); err != nil {
			return err
		}
		if _, err := tx.InsertOutboxEvent(ctx, "auth.session_start", diff, now); err != nil {
			return err
		}
		ver, err := tx.IncrementMapVersion(ctx)
		if err != nil {
			return err
		}
		return tx.NotifyMapChange(ctx, ver)
	}); err != nil {
		return UserSession{}, err
	}

	m.mu.Lock()
	m.sessions[nodeID] = sess
	m.users[userID] = policy.UserInput{
		ID:     userID,
		Email:  claims.Email,
		Status: "active",
		Groups: slices.Clone(claims.Groups),
	}
	cb := m.onChange
	m.mu.Unlock()

	if cb != nil {
		cb(tenantID)
	}
	return sess, nil
}

// RevokeUserSessions revokes all active sessions for userID in tenantID and triggers recompile.
func (m *OIDCManager) RevokeUserSessions(ctx context.Context, tenantID, userID uuid.UUID) int {
	now := m.clock.Now()
	m.mu.Lock()
	revoked := 0
	for nid, s := range m.sessions {
		if s.TenantID == tenantID && s.UserID == userID && s.RevokedAt == nil {
			s.RevokedAt = &now
			m.sessions[nid] = s
			revoked++
		}
	}
	cb := m.onChange
	m.mu.Unlock()

	if revoked > 0 && cb != nil {
		cb(tenantID)
	}
	return revoked
}

// SweepExpiredSessions detects expired sessions and triggers map recompilation.
func (m *OIDCManager) SweepExpiredSessions(ctx context.Context, tenantID uuid.UUID) int {
	now := m.clock.Now()
	m.mu.Lock()
	expired := 0
	for nid, s := range m.sessions {
		if s.TenantID == tenantID && s.RevokedAt == nil && !s.ExpiresAt.After(now) {
			s.RevokedAt = &now
			m.sessions[nid] = s
			expired++
		}
	}
	cb := m.onChange
	m.mu.Unlock()

	if expired > 0 {
		_ = m.store.WithTenant(ctx, tenantID, func(ctx context.Context, tx store.TenantStore) error {
			ver, err := tx.IncrementMapVersion(ctx)
			if err != nil {
				return err
			}
			return tx.NotifyMapChange(ctx, ver)
		})
		if cb != nil {
			cb(tenantID)
		}
	}
	return expired
}

// ActiveSessionForNode returns the policy.SessionState for nodeID if active and unexpired.
func (m *OIDCManager) ActiveSessionForNode(nodeID uuid.UUID) (UserSession, bool) {
	now := m.clock.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[nodeID]
	if !ok || s.RevokedAt != nil || !s.ExpiresAt.After(now) {
		return UserSession{}, false
	}
	return s, true
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func randomBase64URL(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// TestOIDCProvider is a lightweight RS256 OIDC issuer for local dev and E2E tests.
type TestOIDCProvider struct {
	Issuer   string
	ClientID string
	PrivKey  *rsa.PrivateKey
	KeyID    string
	Clock    clock.Clock

	mu    sync.Mutex
	codes map[string]testAuthCode
}

type testAuthCode struct {
	Sub           string
	Email         string
	Groups        []string
	Nonce         string
	CodeChallenge string
	ExpiresAt     time.Time
}

// NewTestOIDCProvider creates an RS256 test OIDC IdP.
func NewTestOIDCProvider(issuer, clientID string, clk clock.Clock) (*TestOIDCProvider, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	if clk == nil {
		clk = clock.System()
	}
	return &TestOIDCProvider{
		Issuer:   strings.TrimRight(issuer, "/"),
		ClientID: clientID,
		PrivKey:  key,
		KeyID:    "test-key-1",
		Clock:    clk,
		codes:    make(map[string]testAuthCode),
	}, nil
}

// IssueCode mints a one-time authorization code for PKCE flow testing.
func (p *TestOIDCProvider) IssueCode(sub, email string, groups []string, nonce, codeChallenge string) (string, error) {
	code, err := randomBase64URL(18)
	if err != nil {
		return "", err
	}
	p.mu.Lock()
	p.codes[code] = testAuthCode{
		Sub:           sub,
		Email:         email,
		Groups:        slices.Clone(groups),
		Nonce:         nonce,
		CodeChallenge: codeChallenge,
		ExpiresAt:     p.Clock.Now().Add(5 * time.Minute),
	}
	p.mu.Unlock()
	return code, nil
}

// SignIDToken signs a test RS256 JWT ID token (useful for negative expiry/tamper tests).
func (p *TestOIDCProvider) SignIDToken(sub, email string, groups []string, nonce string, exp time.Time) (string, error) {
	hdr := map[string]any{"alg": "RS256", "typ": "JWT", "kid": p.KeyID}
	claims := map[string]any{
		"iss":    p.Issuer,
		"sub":    sub,
		"aud":    p.ClientID,
		"email":  email,
		"groups": groups,
		"nonce":  nonce,
		"iat":    p.Clock.Now().Unix(),
		"exp":    exp.Unix(),
	}
	hb, _ := json.Marshal(hdr)
	cb, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.PrivKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Handler returns the OIDC discovery, JWKS, authorize, and token HTTP endpoints.
func (p *TestOIDCProvider) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                p.Issuer,
			"authorization_endpoint":                p.Issuer + "/authorize",
			"token_endpoint":                        p.Issuer + "/token",
			"jwks_uri":                              p.Issuer + "/jwks",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		nBytes := p.PrivKey.N.Bytes()
		eBytes := big.NewInt(int64(p.PrivKey.E)).Bytes()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA",
				"alg": "RS256",
				"use": "sig",
				"kid": p.KeyID,
				"n":   base64.RawURLEncoding.EncodeToString(nBytes),
				"e":   base64.RawURLEncoding.EncodeToString(eBytes),
			}},
		})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		email := q.Get("login_hint")
		if email == "" {
			email = "alice@acme.com"
		}
		groups := []string{"engineering"}
		if g := q.Get("groups"); g != "" {
			groups = strings.Split(g, ",")
		}
		code, err := p.IssueCode(email, email, groups, q.Get("nonce"), q.Get("code_challenge"))
		if err != nil {
			http.Error(w, "code gen error", http.StatusInternalServerError)
			return
		}
		redir := q.Get("redirect_uri")
		u, err := url.Parse(redir)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			http.Error(w, "bad redirect_uri", http.StatusBadRequest)
			return
		}
		rq := u.Query()
		rq.Set("code", code)
		rq.Set("state", q.Get("state"))
		u.RawQuery = rq.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound) // #nosec G710 -- in-memory test OIDC provider validates scheme/host above
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		code := r.FormValue("code")
		verifier := r.FormValue("code_verifier")

		p.mu.Lock()
		ac, ok := p.codes[code]
		if ok {
			delete(p.codes, code)
		}
		p.mu.Unlock()
		if !ok || !ac.ExpiresAt.After(p.Clock.Now()) {
			http.Error(w, "invalid_grant", http.StatusBadRequest)
			return
		}
		if ac.CodeChallenge != "" && pkceS256(verifier) != ac.CodeChallenge {
			http.Error(w, "invalid_grant pkce", http.StatusBadRequest)
			return
		}
		idToken, err := p.SignIDToken(ac.Sub, ac.Email, ac.Groups, ac.Nonce, p.Clock.Now().Add(time.Hour))
		if err != nil {
			http.Error(w, "sign error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok-" + code,
			"token_type":   "Bearer",
			"expires_in":   3600,
			"id_token":     idToken,
		})
	})
	return mux
}
