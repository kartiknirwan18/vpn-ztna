// Package api implements the OpenAPI-governed Admin & Response REST API (/v1/*)
// with tenant-scoped Bearer credentials, RBAC permissions, idempotency keys,
// RFC 9457 Problem Details errors, cursor pagination, rate limiting, and audit logs.
package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/identity"
	"github.com/vpn-ztna/vpn-ztna/internal/policy"
	"github.com/vpn-ztna/vpn-ztna/internal/store"
)

// Role constants and permission matrix.
const (
	RoleOwner         = "owner"
	RoleSecurityAdmin = "security_admin"
	RoleNetworkAdmin  = "network_admin"
	RoleResponder     = "responder"
	RoleAuditor       = "auditor"
)

var rolePermissions = map[string]map[string]bool{
	RoleOwner: {
		"devices:read": true, "devices:write": true, "tokens:write": true,
		"policies:read": true, "policies:write": true, "sites:write": true,
		"resources:write": true, "risk:write": true, "response:write": true,
		"audit:read": true, "settings:write": true, "users:write": true,
	},
	RoleSecurityAdmin: {
		"devices:read": true, "devices:write": true, "policies:read": true,
		"policies:write": true, "risk:write": true, "response:write": true,
		"audit:read": true, "users:write": true,
	},
	RoleNetworkAdmin: {
		"devices:read": true, "devices:write": true, "tokens:write": true,
		"sites:write": true, "resources:write": true, "policies:read": true,
	},
	RoleResponder: {
		"devices:read": true, "risk:write": true, "response:write": true, "audit:read": true,
	},
	RoleAuditor: {
		"devices:read": true, "policies:read": true, "audit:read": true,
	},
}

// Credential represents an authenticated tenant-scoped service or admin token.
type Credential struct {
	ID       string
	TenantID uuid.UUID
	Role     string
	Hash     [32]byte
	RateRPM  int
}

type cachedIdempResp struct {
	Status int
	Body   []byte
}

type rateBucket struct {
	windowStart time.Time
	count       int
}

// SiteRecord, ResourceRecord, PolicyRecord, PostureRuleRecord, GatewayRecord hold control-plane config state.
type SiteRecord struct {
	ID       uuid.UUID `json:"id"`
	TenantID uuid.UUID `json:"tenant_id"`
	Name     string    `json:"name"`
}

type ResourceRecord struct {
	ID       uuid.UUID `json:"id"`
	TenantID uuid.UUID `json:"tenant_id"`
	SiteID   uuid.UUID `json:"site_id"`
	Type     string    `json:"type"`
	Address  string    `json:"address"`
	Ports    []uint16  `json:"ports"`
	Protocol string    `json:"protocol"`
}

type PolicyRecord struct {
	ID        uuid.UUID               `json:"id"`
	TenantID  uuid.UUID               `json:"tenant_id"`
	Name      string                  `json:"name"`
	Enabled   bool                    `json:"enabled"`
	Mode      string                  `json:"mode"`
	Version   int                     `json:"version"`
	CedarText string                  `json:"cedar_text"`
	Ports     []uint16                `json:"ports,omitempty"`
	Protocols []string                `json:"protocols,omitempty"`
	Tests     []policy.PolicyTestCase `json:"tests,omitempty"`
}

// Server serves the /v1/* Admin & Response REST API.
type Server struct {
	store       store.Store
	identity    *identity.Service
	oidc        *identity.OIDCManager
	clock       clock.Clock
	logger      *slog.Logger
	onMapChange func(tenantID uuid.UUID)

	mu           sync.Mutex
	creds        map[string]Credential // credential ID / prefix -> Credential
	idempotency  map[string]cachedIdempResp
	rates        map[string]rateBucket
	isolated     map[uuid.UUID]bool
	riskScores   map[uuid.UUID]int32
	sites        map[uuid.UUID]SiteRecord
	resources    map[uuid.UUID]ResourceRecord
	policies     map[uuid.UUID]PolicyRecord
	postureRules map[uuid.UUID]map[string]string
	settings     map[uuid.UUID]map[string]any
}

// NewServer creates an API server.
func NewServer(st store.Store, idSvc *identity.Service, oidcMgr *identity.OIDCManager, clk clock.Clock, logger *slog.Logger, onMapChange func(tenantID uuid.UUID)) *Server {
	if clk == nil {
		clk = clock.System()
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		store:        st,
		identity:     idSvc,
		oidc:         oidcMgr,
		clock:        clk,
		logger:       logger,
		onMapChange:  onMapChange,
		creds:        make(map[string]Credential),
		idempotency:  make(map[string]cachedIdempResp),
		rates:        make(map[string]rateBucket),
		isolated:     make(map[uuid.UUID]bool),
		riskScores:   make(map[uuid.UUID]int32),
		sites:        make(map[uuid.UUID]SiteRecord),
		resources:    make(map[uuid.UUID]ResourceRecord),
		policies:     make(map[uuid.UUID]PolicyRecord),
		postureRules: make(map[uuid.UUID]map[string]string),
		settings:     make(map[uuid.UUID]map[string]any),
	}
}

// RegisterCredential registers a Bearer token (storing only its SHA-256 hash).
func (s *Server) RegisterCredential(id string, tenantID uuid.UUID, role, rawToken string, rateRPM int) {
	if rateRPM <= 0 {
		rateRPM = 600
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.creds[id] = Credential{
		ID:       id,
		TenantID: tenantID,
		Role:     role,
		Hash:     sha256.Sum256([]byte(rawToken)),
		RateRPM:  rateRPM,
	}
}

// IsIsolated reports whether nodeID is currently isolated.
func (s *Server) IsIsolated(nodeID uuid.UUID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.isolated[nodeID]
}

// RiskScore returns the external override risk score if set.
func (s *Server) RiskScore(entityID uuid.UUID) (int32, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.riskScores[entityID]
	return v, ok
}

// Handler returns the HTTP handler for all /v1/* endpoints.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /v1/risk/devices/{id}", s.withAuth("risk:write", s.handleSetRisk))
	mux.HandleFunc("PUT /v1/risk/users/{id}", s.withAuth("risk:write", s.handleSetRisk))
	mux.HandleFunc("POST /v1/response/isolate", s.withAuth("response:write", s.handleIsolate))
	mux.HandleFunc("POST /v1/response/release", s.withAuth("response:write", s.handleRelease))
	mux.HandleFunc("POST /v1/response/revoke-session", s.withAuth("response:write", s.handleRevokeSession))

	mux.HandleFunc("GET /v1/devices", s.withAuth("devices:read", s.handleListDevices))
	mux.HandleFunc("POST /v1/enrolment-tokens", s.withAuth("tokens:write", s.handleCreateEnrolmentToken))
	mux.HandleFunc("GET /v1/enrolment-tokens", s.withAuth("devices:read", s.handleListEnrolmentTokens))
	mux.HandleFunc("POST /v1/sites", s.withAuth("sites:write", s.handleCreateSite))
	mux.HandleFunc("GET /v1/sites", s.withAuth("devices:read", s.handleListSites))
	mux.HandleFunc("POST /v1/resources", s.withAuth("resources:write", s.handleCreateResource))
	mux.HandleFunc("GET /v1/resources", s.withAuth("policies:read", s.handleListResources))
	mux.HandleFunc("POST /v1/policies", s.withAuth("policies:write", s.handleCreatePolicy))
	mux.HandleFunc("GET /v1/policies", s.withAuth("policies:read", s.handleListPolicies))
	mux.HandleFunc("POST /v1/policies/{id}/simulate", s.withAuth("policies:read", s.handleSimulatePolicy))
	mux.HandleFunc("GET /v1/audit", s.withAuth("audit:read", s.handleListAudit))
	mux.HandleFunc("GET /v1/activity", s.withAuth("audit:read", s.handleListAudit))
	mux.HandleFunc("GET /v1/settings/auth", s.withAuth("policies:read", s.handleGetAuthSettings))
	mux.HandleFunc("PUT /v1/settings/auth", s.withAuth("settings:write", s.handlePutAuthSettings))
	return mux
}

type authedHandler func(w http.ResponseWriter, r *http.Request, cred Credential)

func (s *Server) withAuth(perm string, next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authHdr := r.Header.Get("Authorization")
		if !strings.HasPrefix(authHdr, "Bearer ") {
			writeProblem(w, http.StatusUnauthorized, "unauthorized", "missing bearer token")
			return
		}
		raw := strings.TrimPrefix(authHdr, "Bearer ")
		sum := sha256.Sum256([]byte(raw))

		s.mu.Lock()
		var matched *Credential
		for _, c := range s.creds {
			if subtle.ConstantTimeCompare(c.Hash[:], sum[:]) == 1 {
				cp := c
				matched = &cp
				break
			}
		}
		if matched == nil {
			s.mu.Unlock()
			writeProblem(w, http.StatusUnauthorized, "unauthorized", "invalid credential")
			return
		}
		if !s.allowRateLocked(*matched) {
			s.mu.Unlock()
			writeProblem(w, http.StatusTooManyRequests, "rate_limit_exceeded", "per-credential rate limit exceeded")
			return
		}
		s.mu.Unlock()

		perms := rolePermissions[matched.Role]
		if !perms[perm] {
			writeProblem(w, http.StatusForbidden, "forbidden", "missing permission "+perm)
			return
		}

		// Check idempotency key on POST creates.
		idempKey := r.Header.Get("Idempotency-Key")
		if r.Method == http.MethodPost && idempKey != "" {
			cacheKey := matched.TenantID.String() + "|" + r.URL.Path + "|" + idempKey
			s.mu.Lock()
			cached, ok := s.idempotency[cacheKey]
			s.mu.Unlock()
			if ok {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(cached.Status)
				_, _ = w.Write(cached.Body)
				return
			}
			rec := &responseCapture{ResponseWriter: w, status: http.StatusOK}
			next(rec, r, *matched)
			if rec.status >= 200 && rec.status < 300 {
				s.mu.Lock()
				s.idempotency[cacheKey] = cachedIdempResp{Status: rec.status, Body: slices.Clone(rec.body)}
				s.mu.Unlock()
			}
			return
		}

		next(w, r, *matched)
	}
}

func (s *Server) allowRateLocked(c Credential) bool {
	now := s.clock.Now()
	b := s.rates[c.ID]
	if now.Sub(b.windowStart) >= time.Minute {
		b = rateBucket{windowStart: now, count: 0}
	}
	if b.count >= c.RateRPM {
		return false
	}
	b.count++
	s.rates[c.ID] = b
	return true
}

func (s *Server) handleSetRisk(w http.ResponseWriter, r *http.Request, cred Credential) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "bad_request", "invalid target id")
		return
	}
	var req struct {
		Score  int32  `json:"score"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeProblem(w, http.StatusBadRequest, "bad_request", "invalid JSON")
		return
	}
	if req.Score < 0 || req.Score > 100 {
		writeProblem(w, http.StatusBadRequest, "bad_request", "score must be between 0 and 100")
		return
	}

	s.mu.Lock()
	s.riskScores[id] = req.Score
	s.mu.Unlock()

	if err := s.recordAuditAndBump(r.Context(), cred, "risk.set", id.String(), map[string]any{"score": req.Score, "reason": req.Reason}); err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	if s.onMapChange != nil {
		s.onMapChange(cred.TenantID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id.String(), "score": req.Score})
}

func (s *Server) handleIsolate(w http.ResponseWriter, r *http.Request, cred Credential) {
	var req struct {
		DeviceID string `json:"device_id"`
		Reason   string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeProblem(w, http.StatusBadRequest, "bad_request", "invalid JSON")
		return
	}
	id, err := uuid.Parse(req.DeviceID)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "bad_request", "invalid device_id")
		return
	}

	s.mu.Lock()
	s.isolated[id] = true
	s.mu.Unlock()

	// Verify node belongs to caller's tenant inside RLS before committing isolation.
	var notFound bool
	err = s.store.WithTenant(r.Context(), cred.TenantID, func(ctx context.Context, tx store.TenantStore) error {
		if _, err := tx.GetNode(ctx, id); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				notFound = true
				return nil
			}
			return err
		}
		diff, _ := json.Marshal(map[string]any{"reason": req.Reason})
		if _, err := tx.AppendAuditLog(ctx, store.AppendAuditLogParams{
			Actor:  cred.ID,
			Action: "response.isolate",
			Target: id.String(),
			Diff:   diff,
			At:     s.clock.Now(),
		}); err != nil {
			return err
		}
		if _, err := tx.InsertOutboxEvent(ctx, "response.isolate", diff, s.clock.Now()); err != nil {
			return err
		}
		ver, err := tx.IncrementMapVersion(ctx)
		if err != nil {
			return err
		}
		return tx.NotifyMapChange(ctx, ver)
	})
	if err != nil {
		s.mu.Lock()
		delete(s.isolated, id)
		s.mu.Unlock()
		writeProblem(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	if notFound {
		s.mu.Lock()
		delete(s.isolated, id)
		s.mu.Unlock()
		writeProblem(w, http.StatusNotFound, "not_found", "device not found in tenant")
		return
	}

	if s.onMapChange != nil {
		s.onMapChange(cred.TenantID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"device_id": id.String(), "isolated": true})
}

func (s *Server) handleRelease(w http.ResponseWriter, r *http.Request, cred Credential) {
	var req struct {
		DeviceID string `json:"device_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeProblem(w, http.StatusBadRequest, "bad_request", "invalid JSON")
		return
	}
	id, err := uuid.Parse(req.DeviceID)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "bad_request", "invalid device_id")
		return
	}
	s.mu.Lock()
	delete(s.isolated, id)
	s.mu.Unlock()
	if err := s.recordAuditAndBump(r.Context(), cred, "response.release", id.String(), map[string]any{"isolated": false}); err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	if s.onMapChange != nil {
		s.onMapChange(cred.TenantID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"device_id": id.String(), "isolated": false})
}

func (s *Server) handleRevokeSession(w http.ResponseWriter, r *http.Request, cred Credential) {
	var req struct {
		UserID string `json:"user_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeProblem(w, http.StatusBadRequest, "bad_request", "invalid JSON")
		return
	}
	uid, err := uuid.Parse(req.UserID)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "bad_request", "invalid user_id")
		return
	}
	revoked := 0
	if s.oidc != nil {
		revoked = s.oidc.RevokeUserSessions(r.Context(), cred.TenantID, uid)
	}
	if err := s.recordAuditAndBump(r.Context(), cred, "response.revoke_session", uid.String(), map[string]any{"revoked": revoked}); err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	if s.onMapChange != nil {
		s.onMapChange(cred.TenantID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"user_id": uid.String(), "revoked_count": revoked})
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request, cred Credential) {
	cursor := uuid.Nil
	if c := r.URL.Query().Get("cursor"); c != "" {
		parsed, err := uuid.Parse(c)
		if err != nil {
			writeProblem(w, http.StatusBadRequest, "bad_request", "invalid cursor")
			return
		}
		cursor = parsed
	}
	limit := int32(50)
	if l := r.URL.Query().Get("limit"); l != "" {
		if v, err := strconv.Atoi(l); err == nil && v > 0 && v <= 200 {
			limit = int32(v) // #nosec G109,G115 -- bounds-checked in (0, 200]
		}
	}
	var items []store.Node
	if err := s.store.WithTenant(r.Context(), cred.TenantID, func(ctx context.Context, tx store.TenantStore) error {
		var err error
		items, err = tx.ListNodes(ctx, cursor, limit)
		return err
	}); err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	s.mu.Lock()
	for i := range items {
		if s.isolated[items[i].ID] {
			items[i].Status = "isolated"
		}
		if rs, ok := s.riskScores[items[i].ID]; ok {
			items[i].RiskScore = rs
		}
	}
	s.mu.Unlock()
	nextCursor := ""
	if len(items) == int(limit) {
		nextCursor = items[len(items)-1].ID.String()
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "next_cursor": nextCursor})
}

func (s *Server) handleCreateEnrolmentToken(w http.ResponseWriter, r *http.Request, cred Credential) {
	var req struct {
		Tags      []string `json:"tags"`
		Reusable  bool     `json:"reusable"`
		MaxUses   int32    `json:"max_uses"`
		Ephemeral bool     `json:"ephemeral"`
		TTLHours  int      `json:"ttl_hours"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeProblem(w, http.StatusBadRequest, "bad_request", "invalid JSON")
		return
	}
	ttl := time.Duration(req.TTLHours) * time.Hour
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	created, err := s.identity.CreateEnrolmentToken(r.Context(), identity.CreateTokenParams{
		TenantID:  cred.TenantID,
		Actor:     cred.ID,
		Tags:      req.Tags,
		Reusable:  req.Reusable,
		MaxUses:   req.MaxUses,
		Ephemeral: req.Ephemeral,
		TTL:       ttl,
	})
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":         created.Token.ID.String(),
		"token":      created.Value, // returned once
		"tags":       created.Token.Tags,
		"reusable":   created.Token.Reusable,
		"ephemeral":  created.Token.Ephemeral,
		"expires_at": created.Token.ExpiresAt,
	})
}

func (s *Server) handleListEnrolmentTokens(w http.ResponseWriter, r *http.Request, cred Credential) {
	var items []store.EnrolmentToken
	if err := s.store.WithTenant(r.Context(), cred.TenantID, func(ctx context.Context, tx store.TenantStore) error {
		var err error
		items, err = tx.ListEnrolmentTokens(ctx, uuid.Nil, 50)
		return err
	}); err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleCreateSite(w http.ResponseWriter, r *http.Request, cred Credential) {
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Name) == "" {
		writeProblem(w, http.StatusBadRequest, "bad_request", "site name required")
		return
	}
	rec := SiteRecord{ID: uuid.New(), TenantID: cred.TenantID, Name: strings.TrimSpace(req.Name)}
	s.mu.Lock()
	s.sites[rec.ID] = rec
	s.mu.Unlock()
	_ = s.recordAuditAndBump(r.Context(), cred, "site.create", rec.ID.String(), rec)
	writeJSON(w, http.StatusCreated, rec)
}

func (s *Server) handleListSites(w http.ResponseWriter, r *http.Request, cred Credential) {
	s.mu.Lock()
	var out []SiteRecord
	for _, sr := range s.sites {
		if sr.TenantID == cred.TenantID {
			out = append(out, sr)
		}
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID.String() < out[j].ID.String() })
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) handleCreateResource(w http.ResponseWriter, r *http.Request, cred Credential) {
	var req ResourceRecord
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Address == "" {
		writeProblem(w, http.StatusBadRequest, "bad_request", "valid resource payload required")
		return
	}
	req.ID = uuid.New()
	req.TenantID = cred.TenantID
	s.mu.Lock()
	s.resources[req.ID] = req
	s.mu.Unlock()
	_ = s.recordAuditAndBump(r.Context(), cred, "resource.create", req.ID.String(), req)
	writeJSON(w, http.StatusCreated, req)
}

func (s *Server) handleListResources(w http.ResponseWriter, r *http.Request, cred Credential) {
	s.mu.Lock()
	var out []ResourceRecord
	for _, rr := range s.resources {
		if rr.TenantID == cred.TenantID {
			out = append(out, rr)
		}
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) handleCreatePolicy(w http.ResponseWriter, r *http.Request, cred Credential) {
	var req PolicyRecord
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" || req.CedarText == "" {
		writeProblem(w, http.StatusBadRequest, "bad_request", "policy name and cedar_text required")
		return
	}
	req.ID = uuid.New()
	req.TenantID = cred.TenantID
	req.Version = 1
	if req.Mode == "" {
		req.Mode = "enforce"
	}
	// Validate Cedar syntax via policy.Compile before saving.
	snap := s.buildSnapshotLocked(cred.TenantID, []policy.PolicyInput{{
		ID:        req.ID,
		Name:      req.Name,
		Enabled:   true,
		Mode:      req.Mode,
		CedarText: req.CedarText,
		Ports:     req.Ports,
		Protocols: req.Protocols,
	}})
	if _, err := policy.Compile(snap); err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, "invalid_policy", err.Error())
		return
	}
	s.mu.Lock()
	s.policies[req.ID] = req
	s.mu.Unlock()
	_ = s.recordAuditAndBump(r.Context(), cred, "policy.create", req.ID.String(), req)
	writeJSON(w, http.StatusCreated, req)
}

func (s *Server) handleListPolicies(w http.ResponseWriter, r *http.Request, cred Credential) {
	s.mu.Lock()
	var out []PolicyRecord
	for _, p := range s.policies {
		if p.TenantID == cred.TenantID {
			out = append(out, p)
		}
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) handleSimulatePolicy(w http.ResponseWriter, r *http.Request, cred Credential) {
	var candidate PolicyRecord
	if err := json.NewDecoder(r.Body).Decode(&candidate); err != nil || candidate.CedarText == "" {
		writeProblem(w, http.StatusBadRequest, "bad_request", "candidate cedar_text required")
		return
	}
	pid, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		pid = uuid.New()
	}

	s.mu.Lock()
	var existing []policy.PolicyInput
	for _, p := range s.policies {
		if p.TenantID == cred.TenantID {
			existing = append(existing, policy.PolicyInput{
				ID: p.ID, Name: p.Name, Enabled: p.Enabled, Mode: p.Mode, CedarText: p.CedarText, Ports: p.Ports, Protocols: p.Protocols,
			})
		}
	}
	s.mu.Unlock()

	beforeOut, err := policy.Compile(s.buildSnapshotLocked(cred.TenantID, existing))
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, "compile_error", err.Error())
		return
	}
	afterPolicies := append(slices.Clone(existing), policy.PolicyInput{
		ID: pid, Name: candidate.Name, Enabled: true, Mode: "enforce", CedarText: candidate.CedarText, Ports: candidate.Ports, Protocols: candidate.Protocols,
	})
	afterOut, err := policy.Compile(s.buildSnapshotLocked(cred.TenantID, afterPolicies))
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, "compile_error", err.Error())
		return
	}

	var gained []string
	var lost []string
	for nid, art := range afterOut.Nodes {
		beforePeers := make(map[string]bool)
		for _, p := range beforeOut.Nodes[nid].Peers {
			beforePeers[p.Name] = true
		}
		afterPeers := make(map[string]bool)
		for _, p := range art.Peers {
			afterPeers[p.Name] = true
			if !beforePeers[p.Name] {
				gained = append(gained, fmt.Sprintf("%s -> %s", nid.String()[:8], p.Name))
			}
		}
		for name := range beforePeers {
			if !afterPeers[name] {
				lost = append(lost, fmt.Sprintf("%s -> %s", nid.String()[:8], name))
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"gained_access": gained, "lost_access": lost})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request, cred Credential) {
	var afterSeq int64
	if c := r.URL.Query().Get("cursor"); c != "" {
		afterSeq, _ = strconv.ParseInt(c, 10, 64)
	}
	var entries []store.AuditLogEntry
	if err := s.store.WithTenant(r.Context(), cred.TenantID, func(ctx context.Context, tx store.TenantStore) error {
		var err error
		entries, err = tx.ListAuditLog(ctx, afterSeq, 50)
		return err
	}); err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": entries})
}

func (s *Server) handleGetAuthSettings(w http.ResponseWriter, r *http.Request, cred Credential) {
	s.mu.Lock()
	cfg := s.settings[cred.TenantID]
	s.mu.Unlock()
	if cfg == nil {
		cfg = map[string]any{"auth_mode": "external"}
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handlePutAuthSettings(w http.ResponseWriter, r *http.Request, cred Credential) {
	var req map[string]any
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeProblem(w, http.StatusBadRequest, "bad_request", "invalid JSON")
		return
	}
	mode, _ := req["auth_mode"].(string)
	if mode != "external" && mode != "built-in" {
		writeProblem(w, http.StatusBadRequest, "bad_request", "auth_mode must be external or built-in")
		return
	}
	s.mu.Lock()
	s.settings[cred.TenantID] = req
	s.mu.Unlock()
	_ = s.recordAuditAndBump(r.Context(), cred, "settings.auth.update", cred.TenantID.String(), req)
	writeJSON(w, http.StatusOK, req)
}

func (s *Server) buildSnapshotLocked(tenantID uuid.UUID, policies []policy.PolicyInput) policy.Snapshot {
	return policy.Snapshot{
		TenantID: tenantID,
		Now:      s.clock.Now(),
		Policies: policies,
	}
}

func (s *Server) recordAuditAndBump(ctx context.Context, cred Credential, action, target string, payload any) error {
	raw, _ := json.Marshal(payload)
	return s.store.WithTenant(ctx, cred.TenantID, func(ctx context.Context, tx store.TenantStore) error {
		if _, err := tx.AppendAuditLog(ctx, store.AppendAuditLogParams{
			Actor:  cred.ID,
			Action: action,
			Target: target,
			Diff:   raw,
			At:     s.clock.Now(),
		}); err != nil {
			return err
		}
		if _, err := tx.InsertOutboxEvent(ctx, action, raw, s.clock.Now()); err != nil {
			return err
		}
		ver, err := tx.IncrementMapVersion(ctx)
		if err != nil {
			return err
		}
		return tx.NotifyMapChange(ctx, ver)
	})
}

type responseCapture struct {
	http.ResponseWriter
	status int
	body   []byte
}

func (rc *responseCapture) WriteHeader(code int) {
	rc.status = code
	rc.ResponseWriter.WriteHeader(code)
}

func (rc *responseCapture) Write(p []byte) (int, error) {
	rc.body = append(rc.body, p...)
	return rc.ResponseWriter.Write(p)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeProblem(w http.ResponseWriter, statusCode int, typ, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":   "https://ztna.internal/problems/" + typ,
		"title":  http.StatusText(statusCode),
		"status": statusCode,
		"detail": detail,
	})
}
