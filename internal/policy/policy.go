// Package policy implements Cedar policy evaluation, deterministic per-node compilation
// to network maps and inbound packet filters, reverse-indexed incremental recompilation,
// built-in risk scoring, and pre-save policy tests.
package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cedar-policy/cedar-go"
	"github.com/google/uuid"

	"github.com/vpn-ztna/vpn-ztna/internal/filter"
)

var (
	ErrCompileFailed    = errors.New("policy: cedar compilation failed")
	ErrPolicyTestFailed = errors.New("policy: one or more policy tests failed")
)

// PostureFacts holds typed device posture signals collected by the agent.
type PostureFacts struct {
	Managed       bool   `json:"managed"`
	DiskEncrypted bool   `json:"disk_encrypted"`
	EDRRunning    bool   `json:"edr_running"`
	OS            string `json:"os"`
	OSVersion     string `json:"os_version"`
}

// SessionState captures a user node's current authentication session.
type SessionState struct {
	Active    bool
	MFAMethod string // "passkey", "totp", "external"
	MFAAt     time.Time
	ExpiresAt time.Time
	Revoked   bool
}

// NodeInput is a snapshot of a single enrolled node for policy compilation.
type NodeInput struct {
	ID          uuid.UUID
	Name        string
	UserID      *uuid.UUID
	Tags        []string
	WGPubKey    []byte
	OverlayIP   netip.Addr
	OverlayIPv6 netip.Addr
	Endpoints   []string
	Roles       []string
	Posture     PostureFacts
	RiskScore   int32
	Isolated    bool
	Status      string // "online", "offline", "isolated", "revoked"
	Session     SessionState
}

// UserInput is a snapshot of a directory user.
type UserInput struct {
	ID     uuid.UUID
	Email  string
	Status string // "active", "suspended", "deleted"
	Groups []string
}

// ResourceInput represents an agent-less resource or remediation target.
type ResourceInput struct {
	ID            uuid.UUID
	Name          string
	SiteID        uuid.UUID
	Type          string // "subnet", "host", "application", "web"
	Address       string
	Ports         []uint16
	Protocol      string
	IsRemediation bool
}

// PolicyInput represents an active or report-only Cedar policy.
type PolicyInput struct {
	ID        uuid.UUID
	Name      string
	Enabled   bool
	Mode      string // "enforce" | "report-only"
	CedarText string
	Ports     []uint16 // optional port hints to probe when compiling filter rules
	Protocols []string // optional protocol hints ("tcp", "udp", "icmp")
}

// Snapshot is the immutable input to the pure policy compiler.
type Snapshot struct {
	TenantID   uuid.UUID
	DNSDomain  string
	MapVersion uint64
	Now        time.Time
	Users      []UserInput
	Nodes      []NodeInput
	Resources  []ResourceInput
	Policies   []PolicyInput
}

// CompiledPeer is a deterministic peer entry in a node's NetworkMap.
type CompiledPeer struct {
	NodeID      uuid.UUID
	Name        string
	WGPubKey    []byte
	OverlayIP   netip.Addr
	OverlayIPv6 netip.Addr
	Endpoints   []string
	Roles       []string
	AllowedIPs  []netip.Prefix
}

// CompiledNodeArtifact holds both compiled enforcement outputs for one node.
type CompiledNodeArtifact struct {
	NodeID       uuid.UUID
	Peers        []CompiledPeer
	PacketFilter []filter.Rule
	ReportOnly   []string // human-readable audit hits from report-only policies
}

// CompileOutput holds the full tenant compilation output plus a reverse index.
type CompileOutput struct {
	TenantID   uuid.UUID
	MapVersion uint64
	Nodes      map[uuid.UUID]CompiledNodeArtifact
	Index      *ReverseIndex
}

// PolicyTestCase asserts whether source may reach destination on (port, protocol).
type PolicyTestCase struct {
	Name        string
	Source      string // node name, "user:<email>", or "tag:<name>"
	Destination string // node name or "tag:<name>"
	Port        uint16
	Protocol    string
	Expect      string // "allow" or "deny"
}

// PolicyTestFailure describes a failing policy test assertion.
type PolicyTestFailure struct {
	Case   PolicyTestCase
	Actual string
	Reason string
}

// ReverseIndex maps entity keys ("user:<id>", "group:<name>", "tag:<name>", "node:<id>")
// to the set of node IDs affected by changes to that entity.
type ReverseIndex struct {
	entities map[string]map[uuid.UUID]struct{}
}

func newReverseIndex() *ReverseIndex {
	return &ReverseIndex{entities: make(map[string]map[uuid.UUID]struct{})}
}

func (r *ReverseIndex) add(key string, nodeID uuid.UUID) {
	if r.entities[key] == nil {
		r.entities[key] = make(map[uuid.UUID]struct{})
	}
	r.entities[key][nodeID] = struct{}{}
}

// AffectedNodes returns the sorted slice of node IDs touched by any of the changed entity keys.
func (r *ReverseIndex) AffectedNodes(changedKeys ...string) []uuid.UUID {
	if r == nil {
		return nil
	}
	set := make(map[uuid.UUID]struct{})
	for _, k := range changedKeys {
		for nid := range r.entities[k] {
			set[nid] = struct{}{}
		}
	}
	out := make([]uuid.UUID, 0, len(set))
	for nid := range set {
		out = append(out, nid)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// Compile evaluates all enforcing policies deterministically for every active node.
// It is a pure function with zero I/O. Any Cedar syntax error returns ErrCompileFailed.
func Compile(snap Snapshot) (CompileOutput, error) {
	enforcingPS := cedar.NewPolicySet()
	reportPS := cedar.NewPolicySet()
	candidatePorts := map[uint16]struct{}{}
	candidateProtos := map[string]struct{}{}

	for _, pol := range snap.Policies {
		if !pol.Enabled {
			continue
		}
		ps, err := cedar.NewPolicySetFromBytes(pol.Name+".cedar", []byte(pol.CedarText))
		if err != nil {
			return CompileOutput{}, fmt.Errorf("%w: policy %q: %w", ErrCompileFailed, pol.Name, err)
		}
		for _, p := range pol.Ports {
			if p > 0 {
				candidatePorts[p] = struct{}{}
			}
		}
		for _, pr := range pol.Protocols {
			if pr != "" {
				candidateProtos[strings.ToLower(pr)] = struct{}{}
			}
		}
		// Also extract literal port numbers from Cedar text (e.g. context.port == 5432).
		for _, p := range extractPortLiterals(pol.CedarText) {
			candidatePorts[p] = struct{}{}
		}
		target := enforcingPS
		if pol.Mode == "report-only" {
			target = reportPS
		}
		for id, cp := range ps.All() {
			target.Add(cedar.PolicyID(pol.ID.String()+":"+string(id)), cp)
		}
	}

	if len(candidatePorts) == 0 {
		candidatePorts[443] = struct{}{}
	}
	if len(candidateProtos) == 0 {
		candidateProtos["tcp"] = struct{}{}
	}

	ports := sortedPorts(candidatePorts)
	protos := sortedStrings(candidateProtos)

	usersByID := make(map[uuid.UUID]UserInput, len(snap.Users))
	for _, u := range snap.Users {
		usersByID[u.ID] = u
	}

	sortedNodes := slices.Clone(snap.Nodes)
	sort.Slice(sortedNodes, func(i, j int) bool { return sortedNodes[i].ID.String() < sortedNodes[j].ID.String() })

	entities := buildCedarEntities(sortedNodes, usersByID)
	idx := buildReverseIndex(sortedNodes, usersByID)

	peerAllow := make(map[uuid.UUID]map[uuid.UUID]struct{}, len(sortedNodes))
	inboundRules := make(map[uuid.UUID][]filter.Rule, len(sortedNodes))
	reportHits := make(map[uuid.UUID][]string)
	for _, n := range sortedNodes {
		peerAllow[n.ID] = make(map[uuid.UUID]struct{})
	}

	for i := range sortedNodes {
		src := &sortedNodes[i]
		if !isNodeEligibleSource(src, usersByID, snap.Now) {
			continue
		}
		for j := range sortedNodes {
			if i == j {
				continue
			}
			dst := &sortedNodes[j]
			if dst.Status == "revoked" || dst.Isolated {
				continue
			}

			for _, proto := range protos {
				allowedPorts := make([]uint16, 0)
				for _, port := range ports {
					if evalAccess(enforcingPS, entities, src, dst, usersByID, snap.Now, port, proto) {
						allowedPorts = append(allowedPorts, port)
					} else if hasPolicies(reportPS) && evalAccess(reportPS, entities, src, dst, usersByID, snap.Now, port, proto) {
						reportHits[dst.ID] = append(reportHits[dst.ID], fmt.Sprintf("report-only allow %s->%s %s/%d", src.Name, dst.Name, proto, port))
					}
				}
				if len(allowedPorts) > 0 {
					peerAllow[src.ID][dst.ID] = struct{}{}
					peerAllow[dst.ID][src.ID] = struct{}{}
					inboundRules[dst.ID] = append(inboundRules[dst.ID], filter.Rule{
						SrcPrefixes: []netip.Prefix{netip.PrefixFrom(src.OverlayIP, 32)},
						DstPrefixes: []netip.Prefix{netip.PrefixFrom(dst.OverlayIP, 32)},
						DstPorts:    allowedPorts,
						Protocol:    proto,
					})
				}
			}
		}
	}

	nodesByID := make(map[uuid.UUID]NodeInput, len(sortedNodes))
	for _, n := range sortedNodes {
		nodesByID[n.ID] = n
	}

	out := CompileOutput{
		TenantID:   snap.TenantID,
		MapVersion: snap.MapVersion,
		Nodes:      make(map[uuid.UUID]CompiledNodeArtifact, len(sortedNodes)),
		Index:      idx,
	}
	for _, n := range sortedNodes {
		if n.Status == "revoked" {
			continue
		}
		var peers []CompiledPeer
		if !n.Isolated {
			for peerID := range peerAllow[n.ID] {
				pn := nodesByID[peerID]
				if pn.Isolated || pn.Status == "revoked" {
					continue
				}
				peers = append(peers, CompiledPeer{
					NodeID:      pn.ID,
					Name:        pn.Name,
					WGPubKey:    slices.Clone(pn.WGPubKey),
					OverlayIP:   pn.OverlayIP,
					OverlayIPv6: pn.OverlayIPv6,
					Endpoints:   slices.Clone(pn.Endpoints),
					Roles:       slices.Clone(pn.Roles),
					AllowedIPs: []netip.Prefix{
						netip.PrefixFrom(pn.OverlayIP, 32),
						netip.PrefixFrom(pn.OverlayIPv6, 128),
					},
				})
			}
			sort.Slice(peers, func(i, j int) bool { return peers[i].NodeID.String() < peers[j].NodeID.String() })
		}
		rules := sortRules(inboundRules[n.ID])
		if n.Isolated {
			// Isolated nodes get an empty peer list and drop-all inbound filter.
			rules = nil
		}
		rep := slices.Clone(reportHits[n.ID])
		sort.Strings(rep)
		out.Nodes[n.ID] = CompiledNodeArtifact{
			NodeID:       n.ID,
			Peers:        peers,
			PacketFilter: rules,
			ReportOnly:   rep,
		}
	}
	return out, nil
}

// RunPolicyTests executes all policy assertions against snap and fails on any mismatch.
func RunPolicyTests(snap Snapshot, tests []PolicyTestCase) ([]PolicyTestFailure, error) {
	compiled, err := Compile(snap)
	if err != nil {
		return nil, err
	}
	var failures []PolicyTestFailure
	for _, tc := range tests {
		srcNodes := matchNodesBySelector(snap, tc.Source)
		dstNodes := matchNodesBySelector(snap, tc.Destination)
		if len(srcNodes) == 0 || len(dstNodes) == 0 {
			failures = append(failures, PolicyTestFailure{
				Case:   tc,
				Actual: "unresolved",
				Reason: "source or destination selector matched zero nodes",
			})
			continue
		}
		proto := strings.ToLower(tc.Protocol)
		if proto == "" {
			proto = "tcp"
		}
		for _, src := range srcNodes {
			for _, dst := range dstNodes {
				allowed := isCompiledAllowed(compiled, src, dst, tc.Port, proto)
				actual := "deny"
				if allowed {
					actual = "allow"
				}
				if actual != strings.ToLower(tc.Expect) {
					failures = append(failures, PolicyTestFailure{
						Case:   tc,
						Actual: actual,
						Reason: fmt.Sprintf("%s -> %s (%s/%d): expected %s, got %s", src.Name, dst.Name, proto, tc.Port, tc.Expect, actual),
					})
				}
			}
		}
	}
	if len(failures) > 0 {
		return failures, ErrPolicyTestFailed
	}
	return nil, nil
}

// ComputeBuiltInRiskScore calculates a 0..100 device risk score from posture, alerts, and sign-in anomalies.
func ComputeBuiltInRiskScore(posture PostureFacts, openAlertSeverityScore, anomalyScore int32) int32 {
	var posturePenalty int32
	if !posture.Managed {
		posturePenalty += 15
	}
	if !posture.DiskEncrypted {
		posturePenalty += 15
	}
	if !posture.EDRRunning {
		posturePenalty += 10
	}
	if posturePenalty > 40 {
		posturePenalty = 40
	}
	if openAlertSeverityScore < 0 {
		openAlertSeverityScore = 0
	}
	if openAlertSeverityScore > 40 {
		openAlertSeverityScore = 40
	}
	if anomalyScore < 0 {
		anomalyScore = 0
	}
	if anomalyScore > 20 {
		anomalyScore = 20
	}
	total := posturePenalty + openAlertSeverityScore + anomalyScore
	if total > 100 {
		total = 100
	}
	return total
}

// CompilerManager caches each tenant's last good compiled output so a compile failure
// preserves the previous enforcement state and raises an alert rather than falling back to allow.
type CompilerManager struct {
	mu       sync.Mutex
	lastGood map[uuid.UUID]CompileOutput
	onAlert  func(tenantID uuid.UUID, err error)
}

// NewCompilerManager creates a CompilerManager with an optional alert hook.
func NewCompilerManager(onAlert func(tenantID uuid.UUID, err error)) *CompilerManager {
	return &CompilerManager{
		lastGood: make(map[uuid.UUID]CompileOutput),
		onAlert:  onAlert,
	}
}

// CompileTenant compiles snap, updating the cached last-good output on success or
// returning the last-good output and invoking onAlert on failure.
func (m *CompilerManager) CompileTenant(snap Snapshot) (CompileOutput, error) {
	out, err := Compile(snap)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		if m.onAlert != nil {
			m.onAlert(snap.TenantID, err)
		}
		if prev, ok := m.lastGood[snap.TenantID]; ok {
			return prev, err
		}
		return CompileOutput{TenantID: snap.TenantID, Nodes: map[uuid.UUID]CompiledNodeArtifact{}}, err
	}
	m.lastGood[snap.TenantID] = out
	return out, nil
}

func isNodeEligibleSource(n *NodeInput, users map[uuid.UUID]UserInput, now time.Time) bool {
	if n.Status == "revoked" || n.Isolated {
		return false
	}
	if n.UserID != nil {
		u, ok := users[*n.UserID]
		if !ok || u.Status != "active" {
			return false
		}
		if !n.Session.Active || n.Session.Revoked {
			return false
		}
		if !n.Session.ExpiresAt.IsZero() && !n.Session.ExpiresAt.After(now) {
			return false
		}
	}
	return true
}

func buildCedarEntities(nodes []NodeInput, users map[uuid.UUID]UserInput) cedar.EntityMap {
	em := cedar.EntityMap{}
	for _, u := range users {
		var parents []cedar.EntityUID
		for _, g := range u.Groups {
			gid := cedar.NewEntityUID("Group", cedar.String(g))
			parents = append(parents, gid)
			if _, ok := em[gid]; !ok {
				em[gid] = cedar.Entity{UID: gid}
			}
		}
		uid := cedar.NewEntityUID("User", cedar.String(u.Email))
		em[uid] = cedar.Entity{
			UID:     uid,
			Parents: cedar.NewEntityUIDSet(parents...),
		}
	}
	for _, n := range nodes {
		var parents []cedar.EntityUID
		for _, t := range n.Tags {
			tid := cedar.NewEntityUID("Tag", cedar.String(t))
			parents = append(parents, tid)
			if _, ok := em[tid]; !ok {
				em[tid] = cedar.Entity{UID: tid}
			}
		}
		if n.UserID != nil {
			if u, ok := users[*n.UserID]; ok {
				parents = append(parents, cedar.NewEntityUID("User", cedar.String(u.Email)))
				for _, g := range u.Groups {
					parents = append(parents, cedar.NewEntityUID("Group", cedar.String(g)))
				}
			}
		}
		nid := cedar.NewEntityUID("Node", cedar.String(n.Name))
		em[nid] = cedar.Entity{
			UID:     nid,
			Parents: cedar.NewEntityUIDSet(parents...),
		}
	}
	return em
}

func buildReverseIndex(nodes []NodeInput, users map[uuid.UUID]UserInput) *ReverseIndex {
	idx := newReverseIndex()
	for _, n := range nodes {
		idx.add("node:"+n.ID.String(), n.ID)
		for _, t := range n.Tags {
			idx.add("tag:"+t, n.ID)
		}
		if n.UserID != nil {
			idx.add("user:"+n.UserID.String(), n.ID)
			if u, ok := users[*n.UserID]; ok {
				for _, g := range u.Groups {
					idx.add("group:"+g, n.ID)
				}
			}
		}
	}
	return idx
}

func hasPolicies(ps *cedar.PolicySet) bool {
	for range ps.All() {
		return true
	}
	return false
}

func evalAccess(ps *cedar.PolicySet, entities cedar.EntityMap, src, dst *NodeInput, users map[uuid.UUID]UserInput, now time.Time, port uint16, proto string) bool {
	if !hasPolicies(ps) {
		return false
	}
	principal := cedar.NewEntityUID("Node", cedar.String(src.Name))
	if src.UserID != nil {
		if u, ok := users[*src.UserID]; ok {
			principal = cedar.NewEntityUID("User", cedar.String(u.Email))
		}
	}
	resource := cedar.NewEntityUID("Node", cedar.String(dst.Name))

	var mfaAge int64 = 999999
	mfaMethod := "none"
	if !src.Session.MFAAt.IsZero() && !now.Before(src.Session.MFAAt) {
		mfaAge = int64(now.Sub(src.Session.MFAAt) / time.Minute)
	}
	if src.Session.MFAMethod != "" {
		mfaMethod = src.Session.MFAMethod
	}

	req := cedar.Request{
		Principal: principal,
		Action:    cedar.NewEntityUID("Action", "connect"),
		Resource:  resource,
		Context: cedar.NewRecord(cedar.RecordMap{
			"port":     cedar.Long(port),
			"protocol": cedar.String(proto),
			"device": cedar.NewRecord(cedar.RecordMap{
				"managed":        cedar.Boolean(src.Posture.Managed),
				"disk_encrypted": cedar.Boolean(src.Posture.DiskEncrypted),
				"edr_running":    cedar.Boolean(src.Posture.EDRRunning),
				"os":             cedar.String(src.Posture.OS),
				"os_version":     cedar.String(src.Posture.OSVersion),
			}),
			"risk": cedar.NewRecord(cedar.RecordMap{
				"score": cedar.Long(src.RiskScore),
			}),
			"session": cedar.NewRecord(cedar.RecordMap{
				"mfa_age_minutes": cedar.Long(mfaAge),
				"mfa_method":      cedar.String(mfaMethod),
				"active":          cedar.Boolean(src.Session.Active),
			}),
		}),
	}
	dec, _ := cedar.Authorize(ps, entities, req)
	return dec == cedar.Allow
}

func extractPortLiterals(cedarText string) []uint16 {
	var out []uint16
	tokens := strings.FieldsFunc(cedarText, func(r rune) bool {
		return r < '0' || r > '9'
	})
	for _, tok := range tokens {
		var p uint16
		var val int
		for _, ch := range tok {
			val = val*10 + int(ch-'0')
			if val > 65535 {
				break
			}
		}
		if val >= 1 && val <= 65535 && strings.Contains(cedarText, "port") {
			p = uint16(val)
			out = append(out, p)
		}
	}
	return out
}

func matchNodesBySelector(snap Snapshot, selector string) []NodeInput {
	var out []NodeInput
	usersByID := make(map[uuid.UUID]UserInput, len(snap.Users))
	for _, u := range snap.Users {
		usersByID[u.ID] = u
	}
	for _, n := range snap.Nodes {
		switch {
		case strings.HasPrefix(selector, "tag:"):
			want := strings.TrimPrefix(selector, "tag:")
			if slices.Contains(n.Tags, want) || slices.Contains(n.Tags, selector) {
				out = append(out, n)
			}
		case strings.HasPrefix(selector, "user:"):
			want := strings.TrimPrefix(selector, "user:")
			if n.UserID != nil && usersByID[*n.UserID].Email == want {
				out = append(out, n)
			}
		case strings.HasPrefix(selector, "group:"):
			want := strings.TrimPrefix(selector, "group:")
			if n.UserID != nil && slices.Contains(usersByID[*n.UserID].Groups, want) {
				out = append(out, n)
			}
		default:
			if n.Name == selector {
				out = append(out, n)
			}
		}
	}
	return out
}

func isCompiledAllowed(out CompileOutput, src, dst NodeInput, port uint16, proto string) bool {
	art, ok := out.Nodes[dst.ID]
	if !ok {
		return false
	}
	for _, r := range art.PacketFilter {
		if r.Protocol != proto && r.Protocol != "any" {
			continue
		}
		srcMatched := false
		for _, pfx := range r.SrcPrefixes {
			if pfx.Contains(src.OverlayIP) {
				srcMatched = true
				break
			}
		}
		if !srcMatched {
			continue
		}
		if len(r.DstPorts) == 0 || slices.Contains(r.DstPorts, port) {
			return true
		}
	}
	return false
}

func sortedPorts(m map[uint16]struct{}) []uint16 {
	out := make([]uint16, 0, len(m))
	for p := range m {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

func sortedStrings(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for s := range m {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func sortRules(rules []filter.Rule) []filter.Rule {
	if len(rules) == 0 {
		return nil
	}
	out := make([]filter.Rule, len(rules))
	for i, r := range rules {
		cp := filter.Rule{
			SrcPrefixes: slices.Clone(r.SrcPrefixes),
			DstPrefixes: slices.Clone(r.DstPrefixes),
			DstPorts:    slices.Clone(r.DstPorts),
			Protocol:    r.Protocol,
		}
		sort.Slice(cp.SrcPrefixes, func(a, b int) bool { return cp.SrcPrefixes[a].String() < cp.SrcPrefixes[b].String() })
		sort.Slice(cp.DstPrefixes, func(a, b int) bool { return cp.DstPrefixes[a].String() < cp.DstPrefixes[b].String() })
		slices.Sort(cp.DstPorts)
		out[i] = cp
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Protocol != out[j].Protocol {
			return out[i].Protocol < out[j].Protocol
		}
		return out[i].SrcPrefixes[0].String() < out[j].SrcPrefixes[0].String()
	})
	return out
}
