// Package roles implements exit node, ephemeral node GC, subnet router, connector,
// and identity-based SSH role state machines and validation.
package roles

import (
	"context"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/policy"
)

var (
	ErrRoleNotApproved  = errors.New("roles: node role has not been approved")
	ErrKillSwitchActive = errors.New("roles: exit node unreachable with kill switch enabled")
	ErrInvalidSSHUser   = errors.New("roles: invalid or disallowed local SSH username")
)

var numericOnly = regexp.MustCompile(`^[0-9]+$`)

// RoleRequest tracks a node's requested extra duty and approval status.
type RoleRequest struct {
	NodeID     uuid.UUID
	TenantID   uuid.UUID
	Role       string // "exit_node", "subnet_router", "connector", "relay", "ssh_server"
	Routes     []netip.Prefix
	Domains    []string
	Approved   bool
	ApprovedBy string
	ApprovedAt time.Time
}

// Manager coordinates role approvals, exit node kill-switch state, overlapping-subnet
// IPv6 NAT64/prefix mappings, and ephemeral node expiry cleanup.
type Manager struct {
	clock clock.Clock

	mu             sync.Mutex
	requests       map[uuid.UUID]map[string]RoleRequest // nodeID -> role -> req
	ephemeralLast  map[uuid.UUID]time.Time
	ephemeralTTL   time.Duration
	exitReachable  map[uuid.UUID]bool
	siteV6Prefixes map[uuid.UUID]netip.Prefix
}

// NewManager creates a roles Manager.
func NewManager(clk clock.Clock, ephemeralTTL time.Duration) *Manager {
	if clk == nil {
		clk = clock.System()
	}
	if ephemeralTTL <= 0 {
		ephemeralTTL = 5 * time.Minute
	}
	return &Manager{
		clock:          clk,
		requests:       make(map[uuid.UUID]map[string]RoleRequest),
		ephemeralLast:  make(map[uuid.UUID]time.Time),
		ephemeralTTL:   ephemeralTTL,
		exitReachable:  make(map[uuid.UUID]bool),
		siteV6Prefixes: make(map[uuid.UUID]netip.Prefix),
	}
}

// RequestRole records a node's request for a role; unapproved requests have zero effect.
func (m *Manager) RequestRole(tenantID, nodeID uuid.UUID, role string, routes []netip.Prefix, domains []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.requests[nodeID] == nil {
		m.requests[nodeID] = make(map[string]RoleRequest)
	}
	cur := m.requests[nodeID][role]
	cur.NodeID = nodeID
	cur.TenantID = tenantID
	cur.Role = role
	cur.Routes = slices.Clone(routes)
	cur.Domains = slices.Clone(domains)
	m.requests[nodeID][role] = cur
}

// ApproveRole marks a requested role as approved by an admin or policy.
func (m *Manager) ApproveRole(nodeID uuid.UUID, role, approver string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.requests[nodeID] == nil {
		return ErrRoleNotApproved
	}
	req, ok := m.requests[nodeID][role]
	if !ok {
		return ErrRoleNotApproved
	}
	req.Approved = true
	req.ApprovedBy = approver
	req.ApprovedAt = m.clock.Now()
	m.requests[nodeID][role] = req
	m.exitReachable[nodeID] = true
	return nil
}

// ApprovedExitAllowedIPs returns 0.0.0.0/0 and ::/0 only when nodeID has an approved exit_node role.
func (m *Manager) ApprovedExitAllowedIPs(nodeID uuid.UUID) []netip.Prefix {
	m.mu.Lock()
	defer m.mu.Unlock()
	req, ok := m.requests[nodeID]["exit_node"]
	if !ok || !req.Approved {
		return nil
	}
	return []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
	}
}

// SetExitReachable updates health status of an exit node for kill-switch evaluation.
func (m *Manager) SetExitReachable(nodeID uuid.UUID, reachable bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.exitReachable[nodeID] = reachable
}

// AllowInternetTraffic enforces the kill switch: if an exit node is selected with killSwitch=true
// and the exit node is unreachable or unapproved, internet traffic is blocked.
func (m *Manager) AllowInternetTraffic(exitNodeID uuid.UUID, killSwitch bool) error {
	if exitNodeID == uuid.Nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	req, ok := m.requests[exitNodeID]["exit_node"]
	if !ok || !req.Approved {
		if killSwitch {
			return ErrKillSwitchActive
		}
		return ErrRoleNotApproved
	}
	if killSwitch && !m.exitReachable[exitNodeID] {
		return ErrKillSwitchActive
	}
	return nil
}

// RecordEphemeralOffline records when an ephemeral node went offline.
func (m *Manager) RecordEphemeralOffline(nodeID uuid.UUID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.ephemeralLast[nodeID]; !exists {
		m.ephemeralLast[nodeID] = m.clock.Now()
	}
}

// SweepExpiredEphemerals returns ephemeral node IDs whose offline grace window has elapsed.
func (m *Manager) SweepExpiredEphemerals() []uuid.UUID {
	now := m.clock.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	var expired []uuid.UUID
	for nid, offlineAt := range m.ephemeralLast {
		if now.Sub(offlineAt) >= m.ephemeralTTL {
			expired = append(expired, nid)
			delete(m.ephemeralLast, nid)
		}
	}
	return expired
}

// MapOverlappingIPv4ToSiteIPv6 maps an overlapping private IPv4 address at siteID
// into a deterministic unique /96 IPv6 prefix (fd01:<siteHash>::<ipv4>) so two sites
// with identical private CIDR ranges remain simultaneously reachable.
func (m *Manager) MapOverlappingIPv4ToSiteIPv6(siteID uuid.UUID, ipv4 netip.Addr) netip.Addr {
	if !ipv4.Is4() {
		return ipv4
	}
	var b [16]byte
	b[0] = 0xfd
	b[1] = 0x01
	copy(b[2:12], siteID[:10])
	a4 := ipv4.As4()
	copy(b[12:16], a4[:])
	return netip.AddrFrom16(b)
}

// AuthorizeSSH evaluates identity-based SSH login on a node without static SSH keys.
// Numeric-only usernames and usernames beginning with '-' are strictly refused.
func AuthorizeSSH(_ context.Context, localUser string, allowedUsers []string, requireRecentMFA bool, sess policy.SessionState, now time.Time) error {
	if localUser == "" || strings.HasPrefix(localUser, "-") || numericOnly.MatchString(localUser) {
		return ErrInvalidSSHUser
	}
	if !slices.Contains(allowedUsers, localUser) {
		return ErrInvalidSSHUser
	}
	if requireRecentMFA {
		if !sess.Active || sess.Revoked || sess.MFAAt.IsZero() || now.Sub(sess.MFAAt) > 15*time.Minute {
			return ErrRoleNotApproved
		}
	}
	return nil
}
