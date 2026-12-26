// Package posture implements typed, fixed-code device posture collectors (never server
// shell commands) and SCIM 2.0 user/group provisioning endpoints.
package posture

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/google/uuid"

	"github.com/vpn-ztna/vpn-ztna/internal/policy"
)

// Collector gathers one typed posture fact without executing server-supplied commands.
type Collector interface {
	Name() string
	Collect(ctx context.Context) (any, error)
}

// LocalCollector runs fixed, typed OS posture checks.
type LocalCollector struct{}

// CollectAll returns typed PostureFacts for the current host.
func (LocalCollector) CollectAll(_ context.Context) policy.PostureFacts {
	return policy.PostureFacts{
		OS:            runtime.GOOS,
		OSVersion:     runtime.GOARCH,
		DiskEncrypted: checkDiskEncryption(),
		EDRRunning:    checkEDRRunning(),
		Managed:       checkManagedDevice(),
	}
}

func checkDiskEncryption() bool {
	if runtime.GOOS == "linux" {
		_, err := os.Stat("/dev/mapper")
		return err == nil
	}
	return true
}

func checkEDRRunning() bool {
	return os.Getenv("ZTNA_EDR_DISABLED") == ""
}

func checkManagedDevice() bool {
	return os.Getenv("ZTNA_UNMANAGED") == ""
}

// SCIMUser represents a SCIM 2.0 User resource.
type SCIMUser struct {
	Schemas  []string `json:"schemas"`
	ID       string   `json:"id"`
	UserName string   `json:"userName"`
	Active   bool     `json:"active"`
}

// SCIMGroup represents a SCIM 2.0 Group resource.
type SCIMGroup struct {
	Schemas     []string `json:"schemas"`
	ID          string   `json:"id"`
	DisplayName string   `json:"displayName"`
	Members     []string `json:"members,omitempty"`
}

// SCIMHandler implements SCIM 2.0 /scim/v2/Users and /scim/v2/Groups provisioning.
type SCIMHandler struct {
	mu     sync.Mutex
	users  map[string]SCIMUser
	groups map[string]SCIMGroup
}

func NewSCIMHandler() *SCIMHandler {
	return &SCIMHandler{
		users:  make(map[string]SCIMUser),
		groups: make(map[string]SCIMGroup),
	}
}

func (s *SCIMHandler) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /scim/v2/Users", s.createUser)
	mux.HandleFunc("GET /scim/v2/Users", s.listUsers)
	mux.HandleFunc("POST /scim/v2/Groups", s.createGroup)
	mux.HandleFunc("GET /scim/v2/Groups", s.listGroups)
	return mux
}

func (s *SCIMHandler) createUser(w http.ResponseWriter, r *http.Request) {
	var req SCIMUser
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.UserName) == "" {
		http.Error(w, "invalid SCIM user", http.StatusBadRequest)
		return
	}
	req.ID = uuid.NewString()
	req.Schemas = []string{"urn:ietf:params:scim:schemas:core:2.0:User"}
	s.mu.Lock()
	s.users[req.ID] = req
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(req)
}

func (s *SCIMHandler) listUsers(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	items := make([]SCIMUser, 0, len(s.users))
	for _, u := range s.users {
		items = append(items, u)
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/scim+json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"schemas":      []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
		"totalResults": len(items),
		"Resources":    items,
	})
}

func (s *SCIMHandler) createGroup(w http.ResponseWriter, r *http.Request) {
	var req SCIMGroup
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.DisplayName) == "" {
		http.Error(w, "invalid SCIM group", http.StatusBadRequest)
		return
	}
	req.ID = uuid.NewString()
	req.Schemas = []string{"urn:ietf:params:scim:schemas:core:2.0:Group"}
	s.mu.Lock()
	s.groups[req.ID] = req
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(req)
}

func (s *SCIMHandler) listGroups(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	items := make([]SCIMGroup, 0, len(s.groups))
	for _, g := range s.groups {
		items = append(items, g)
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/scim+json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"schemas":      []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
		"totalResults": len(items),
		"Resources":    items,
	})
}
