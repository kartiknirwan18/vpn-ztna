package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
)

// MemoryStore is an in-memory Store implementation that enforces tenant isolation,
// uniqueness constraints, transactional rollback, and hash-chained audit logs for unit tests.
type MemoryStore struct {
	mu       sync.Mutex
	tenants  map[uuid.UUID]Tenant
	tokens   map[uuid.UUID]EnrolmentToken
	nodes    map[uuid.UUID]Node
	tags     map[uuid.UUID]Tag
	nodeTags map[uuid.UUID]map[uuid.UUID]bool // nodeID -> tagIDs
	audits   map[uuid.UUID][]AuditLogEntry
	outbox   []OutboxEvent
	notifyFn func(tenantID uuid.UUID, version int64)
}

// NewMemoryStore creates an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		tenants:  make(map[uuid.UUID]Tenant),
		tokens:   make(map[uuid.UUID]EnrolmentToken),
		nodes:    make(map[uuid.UUID]Node),
		tags:     make(map[uuid.UUID]Tag),
		nodeTags: make(map[uuid.UUID]map[uuid.UUID]bool),
		audits:   make(map[uuid.UUID][]AuditLogEntry),
	}
}

// OnNotify registers a callback invoked when NotifyMapChange commits.
func (m *MemoryStore) OnNotify(fn func(tenantID uuid.UUID, version int64)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.notifyFn = fn
}

func (m *MemoryStore) Close() error { return nil }

func (m *MemoryStore) WithTenant(ctx context.Context, tenantID uuid.UUID, fn func(ctx context.Context, tx TenantStore) error) error {
	if tenantID == uuid.Nil {
		return ErrInvalidTenant
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("store: context: %w", err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	snap := m.snapshot()
	tx := &memoryTx{
		store:    m,
		tenantID: tenantID,
	}
	if err := fn(ctx, tx); err != nil {
		m.restore(snap)
		return err
	}
	if m.notifyFn != nil {
		for _, v := range tx.pendingNotifications {
			m.notifyFn(tenantID, v)
		}
	}
	return nil
}

type memSnapshot struct {
	tenants  map[uuid.UUID]Tenant
	tokens   map[uuid.UUID]EnrolmentToken
	nodes    map[uuid.UUID]Node
	tags     map[uuid.UUID]Tag
	nodeTags map[uuid.UUID]map[uuid.UUID]bool
	audits   map[uuid.UUID][]AuditLogEntry
	outbox   []OutboxEvent
}

func (m *MemoryStore) snapshot() memSnapshot {
	s := memSnapshot{
		tenants:  make(map[uuid.UUID]Tenant, len(m.tenants)),
		tokens:   make(map[uuid.UUID]EnrolmentToken, len(m.tokens)),
		nodes:    make(map[uuid.UUID]Node, len(m.nodes)),
		tags:     make(map[uuid.UUID]Tag, len(m.tags)),
		nodeTags: make(map[uuid.UUID]map[uuid.UUID]bool, len(m.nodeTags)),
		audits:   make(map[uuid.UUID][]AuditLogEntry, len(m.audits)),
		outbox:   slices.Clone(m.outbox),
	}
	for k, v := range m.tenants {
		s.tenants[k] = v
	}
	for k, v := range m.tokens {
		v.Hash = bytes.Clone(v.Hash)
		v.Tags = slices.Clone(v.Tags)
		s.tokens[k] = v
	}
	for k, v := range m.nodes {
		v.IdentityPubKey = bytes.Clone(v.IdentityPubKey)
		v.WGPubKey = bytes.Clone(v.WGPubKey)
		v.Posture = bytes.Clone(v.Posture)
		v.Endpoints = slices.Clone(v.Endpoints)
		s.nodes[k] = v
	}
	for k, v := range m.tags {
		s.tags[k] = v
	}
	for k, v := range m.nodeTags {
		cp := make(map[uuid.UUID]bool, len(v))
		for tk, tv := range v {
			cp[tk] = tv
		}
		s.nodeTags[k] = cp
	}
	for k, v := range m.audits {
		s.audits[k] = slices.Clone(v)
	}
	return s
}

func (m *MemoryStore) restore(s memSnapshot) {
	m.tenants = s.tenants
	m.tokens = s.tokens
	m.nodes = s.nodes
	m.tags = s.tags
	m.nodeTags = s.nodeTags
	m.audits = s.audits
	m.outbox = s.outbox
}

type memoryTx struct {
	store                *MemoryStore
	tenantID             uuid.UUID
	pendingNotifications []int64
}

func (tx *memoryTx) CreateTenant(_ context.Context, p CreateTenantParams) (Tenant, error) {
	if _, exists := tx.store.tenants[tx.tenantID]; exists {
		return Tenant{}, ErrConflict
	}
	authMode := p.AuthMode
	if authMode == "" {
		authMode = "external"
	}
	t := Tenant{
		ID:            tx.tenantID,
		Name:          p.Name,
		Region:        p.Region,
		Plan:          p.Plan,
		OverlayCIDR:   p.OverlayCIDR,
		OverlayCIDRv6: p.OverlayCIDRv6,
		DNSDomain:     p.DNSDomain,
		NodeSigning:   p.NodeSigning,
		AuthMode:      authMode,
		CACertPEM:     bytes.Clone(p.CACertPEM),
		CAKeyEnc:      bytes.Clone(p.CAKeyEnc),
		MapVersion:    1,
		CreatedAt:     time.Now().UTC(),
	}
	tx.store.tenants[tx.tenantID] = t
	return t, nil
}

func (tx *memoryTx) GetTenant(_ context.Context) (Tenant, error) {
	t, ok := tx.store.tenants[tx.tenantID]
	if !ok {
		return Tenant{}, ErrNotFound
	}
	return t, nil
}

func (tx *memoryTx) IncrementMapVersion(_ context.Context) (int64, error) {
	t, ok := tx.store.tenants[tx.tenantID]
	if !ok {
		return 0, ErrNotFound
	}
	t.MapVersion++
	tx.store.tenants[tx.tenantID] = t
	return t.MapVersion, nil
}

func (tx *memoryTx) CreateEnrolmentToken(_ context.Context, p CreateEnrolmentTokenParams) (EnrolmentToken, error) {
	for _, existing := range tx.store.tokens {
		if existing.TenantID == tx.tenantID && bytes.Equal(existing.Hash, p.Hash) {
			return EnrolmentToken{}, ErrConflict
		}
	}
	id := p.ID
	if id == uuid.Nil {
		id = uuid.New()
	}
	maxUses := p.MaxUses
	if maxUses == 0 && !p.Reusable {
		maxUses = 1
	}
	tok := EnrolmentToken{
		ID:        id,
		TenantID:  tx.tenantID,
		Hash:      bytes.Clone(p.Hash),
		Tags:      slices.Clone(p.Tags),
		Reusable:  p.Reusable,
		MaxUses:   maxUses,
		Ephemeral: p.Ephemeral,
		ExpiresAt: p.ExpiresAt.UTC(),
		UsedCount: 0,
		CreatedAt: p.CreatedAt.UTC(),
	}
	tx.store.tokens[tok.ID] = tok
	return tok, nil
}

func (tx *memoryTx) GetEnrolmentTokenByHash(_ context.Context, hash []byte) (EnrolmentToken, error) {
	for _, tok := range tx.store.tokens {
		if tok.TenantID == tx.tenantID && bytes.Equal(tok.Hash, hash) {
			return tok, nil
		}
	}
	return EnrolmentToken{}, ErrNotFound
}

func (tx *memoryTx) ConsumeEnrolmentToken(_ context.Context, id uuid.UUID, now time.Time) (EnrolmentToken, error) {
	tok, ok := tx.store.tokens[id]
	if !ok || tok.TenantID != tx.tenantID {
		return EnrolmentToken{}, ErrTokenInvalid
	}
	if tok.RevokedAt != nil || !tok.ExpiresAt.After(now) {
		return EnrolmentToken{}, ErrTokenInvalid
	}
	if !tok.Reusable && tok.UsedCount > 0 {
		return EnrolmentToken{}, ErrTokenInvalid
	}
	if tok.Reusable && tok.MaxUses > 0 && tok.UsedCount >= tok.MaxUses {
		return EnrolmentToken{}, ErrTokenInvalid
	}
	tok.UsedCount++
	tx.store.tokens[id] = tok
	return tok, nil
}

func (tx *memoryTx) ListEnrolmentTokens(_ context.Context, afterID uuid.UUID, limit int32) ([]EnrolmentToken, error) {
	if limit <= 0 {
		limit = 50
	}
	var out []EnrolmentToken
	for _, tok := range tx.store.tokens {
		if tok.TenantID == tx.tenantID && tok.ID.String() > afterID.String() {
			out = append(out, tok)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID.String() < out[j].ID.String() })
	if len(out) > int(limit) {
		out = out[:limit]
	}
	return out, nil
}

func (tx *memoryTx) CreateNode(_ context.Context, p CreateNodeParams) (Node, error) {
	for _, existing := range tx.store.nodes {
		if existing.TenantID != tx.tenantID {
			continue
		}
		if existing.Name == p.Name ||
			existing.OverlayIP == p.OverlayIP ||
			existing.OverlayIPv6 == p.OverlayIPv6 ||
			bytes.Equal(existing.IdentityPubKey, p.IdentityPubKey) ||
			bytes.Equal(existing.WGPubKey, p.WGPubKey) {
			return Node{}, ErrConflict
		}
	}
	id := p.ID
	if id == uuid.Nil {
		id = uuid.New()
	}
	status := p.Status
	if status == "" {
		status = "online"
	}
	posture := bytes.Clone(p.Posture)
	if len(posture) == 0 {
		posture = []byte("{}")
	}
	n := Node{
		ID:             id,
		TenantID:       tx.tenantID,
		UserID:         p.UserID,
		Name:           p.Name,
		IdentityPubKey: bytes.Clone(p.IdentityPubKey),
		WGPubKey:       bytes.Clone(p.WGPubKey),
		OverlayIP:      p.OverlayIP,
		OverlayIPv6:    p.OverlayIPv6,
		OS:             p.OS,
		Posture:        posture,
		RiskScore:      p.RiskScore,
		Ephemeral:      p.Ephemeral,
		Status:         status,
		Endpoints:      slices.Clone(p.Endpoints),
		LastSeen:       p.LastSeen.UTC(),
		CreatedAt:      p.LastSeen.UTC(),
	}
	tx.store.nodes[n.ID] = n
	return n, nil
}

func (tx *memoryTx) GetNode(_ context.Context, id uuid.UUID) (Node, error) {
	n, ok := tx.store.nodes[id]
	if !ok || n.TenantID != tx.tenantID {
		return Node{}, ErrNotFound
	}
	return n, nil
}

func (tx *memoryTx) GetNodeByName(_ context.Context, name string) (Node, error) {
	for _, n := range tx.store.nodes {
		if n.TenantID == tx.tenantID && n.Name == name {
			return n, nil
		}
	}
	return Node{}, ErrNotFound
}

func (tx *memoryTx) ListNodes(_ context.Context, afterID uuid.UUID, limit int32) ([]Node, error) {
	if limit <= 0 {
		limit = 50
	}
	var out []Node
	for _, n := range tx.store.nodes {
		if n.TenantID == tx.tenantID && n.ID.String() > afterID.String() {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID.String() < out[j].ID.String() })
	if len(out) > int(limit) {
		out = out[:limit]
	}
	return out, nil
}

func (tx *memoryTx) ListAllActiveNodes(_ context.Context) ([]Node, error) {
	var out []Node
	for _, n := range tx.store.nodes {
		if n.TenantID == tx.tenantID && n.Status != "revoked" {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID.String() < out[j].ID.String() })
	return out, nil
}

func (tx *memoryTx) ListUsedOverlayIPs(_ context.Context) ([]OverlayIPPair, error) {
	var out []OverlayIPPair
	for _, n := range tx.store.nodes {
		if n.TenantID == tx.tenantID {
			out = append(out, OverlayIPPair{
				IPv4: netip.Addr(n.OverlayIP),
				IPv6: netip.Addr(n.OverlayIPv6),
			})
		}
	}
	return out, nil
}

func (tx *memoryTx) UpdateNodeHeartbeat(_ context.Context, id uuid.UUID, endpoints []string, lastSeen time.Time) (Node, error) {
	n, ok := tx.store.nodes[id]
	if !ok || n.TenantID != tx.tenantID {
		return Node{}, ErrNotFound
	}
	if n.Status == "revoked" || n.Status == "isolated" {
		return Node{}, ErrPermissionDenied
	}
	n.Status = "online"
	n.Endpoints = slices.Clone(endpoints)
	n.LastSeen = lastSeen.UTC()
	tx.store.nodes[id] = n
	return n, nil
}

func (tx *memoryTx) MarkNodeOffline(_ context.Context, id uuid.UUID) (Node, error) {
	n, ok := tx.store.nodes[id]
	if !ok || n.TenantID != tx.tenantID {
		return Node{}, ErrNotFound
	}
	if n.Status == "online" {
		n.Status = "offline"
		tx.store.nodes[id] = n
	}
	return n, nil
}

func (tx *memoryTx) UpdateNodeWGKey(_ context.Context, id uuid.UUID, newWGPubKey []byte) (Node, error) {
	n, ok := tx.store.nodes[id]
	if !ok || n.TenantID != tx.tenantID {
		return Node{}, ErrNotFound
	}
	for _, existing := range tx.store.nodes {
		if existing.TenantID == tx.tenantID && existing.ID != id && bytes.Equal(existing.WGPubKey, newWGPubKey) {
			return Node{}, ErrConflict
		}
	}
	n.WGPubKey = bytes.Clone(newWGPubKey)
	tx.store.nodes[id] = n
	return n, nil
}

func (tx *memoryTx) UpsertTag(_ context.Context, name string) (Tag, error) {
	for _, t := range tx.store.tags {
		if t.TenantID == tx.tenantID && t.Name == name {
			return t, nil
		}
	}
	t := Tag{
		ID:       uuid.New(),
		TenantID: tx.tenantID,
		Name:     name,
	}
	tx.store.tags[t.ID] = t
	return t, nil
}

func (tx *memoryTx) AttachNodeTag(_ context.Context, nodeID, tagID uuid.UUID) error {
	n, ok := tx.store.nodes[nodeID]
	if !ok || n.TenantID != tx.tenantID {
		return ErrNotFound
	}
	t, ok := tx.store.tags[tagID]
	if !ok || t.TenantID != tx.tenantID {
		return ErrNotFound
	}
	if tx.store.nodeTags[nodeID] == nil {
		tx.store.nodeTags[nodeID] = make(map[uuid.UUID]bool)
	}
	tx.store.nodeTags[nodeID][tagID] = true
	return nil
}

func (tx *memoryTx) ListNodeTagNames(_ context.Context) (map[uuid.UUID][]string, error) {
	res := make(map[uuid.UUID][]string)
	for nodeID, tagSet := range tx.store.nodeTags {
		n, ok := tx.store.nodes[nodeID]
		if !ok || n.TenantID != tx.tenantID {
			continue
		}
		var names []string
		for tagID := range tagSet {
			if t, ok := tx.store.tags[tagID]; ok && t.TenantID == tx.tenantID {
				names = append(names, t.Name)
			}
		}
		sort.Strings(names)
		res[nodeID] = names
	}
	return res, nil
}

func (tx *memoryTx) AppendAuditLog(_ context.Context, p AppendAuditLogParams) (AuditLogEntry, error) {
	entries := tx.store.audits[tx.tenantID]
	var seq int64 = 1
	var prevHash []byte
	if len(entries) > 0 {
		last := entries[len(entries)-1]
		seq = last.Seq + 1
		prevHash = bytes.Clone(last.RowHash)
	}
	diff := bytes.Clone(p.Diff)
	if len(diff) == 0 {
		diff = []byte("{}")
	}
	at := p.At.UTC()
	rowHash := ComputeAuditRowHash(tx.tenantID, seq, p.Actor, p.Action, p.Target, diff, at, prevHash)
	entry := AuditLogEntry{
		ID:       uuid.New(),
		TenantID: tx.tenantID,
		Seq:      seq,
		Actor:    p.Actor,
		Action:   p.Action,
		Target:   p.Target,
		Diff:     diff,
		At:       at,
		PrevHash: prevHash,
		RowHash:  rowHash,
	}
	tx.store.audits[tx.tenantID] = append(entries, entry)
	return entry, nil
}

func (tx *memoryTx) ListAuditLog(_ context.Context, afterSeq int64, limit int32) ([]AuditLogEntry, error) {
	if limit <= 0 {
		limit = 50
	}
	var out []AuditLogEntry
	for _, e := range tx.store.audits[tx.tenantID] {
		if e.Seq > afterSeq {
			out = append(out, e)
		}
	}
	if len(out) > int(limit) {
		out = out[:limit]
	}
	return out, nil
}

func (tx *memoryTx) InsertOutboxEvent(_ context.Context, eventType string, payload []byte, now time.Time) (OutboxEvent, error) {
	ev := OutboxEvent{
		ID:        uuid.New(),
		TenantID:  tx.tenantID,
		EventType: eventType,
		Payload:   bytes.Clone(payload),
		CreatedAt: now.UTC(),
	}
	tx.store.outbox = append(tx.store.outbox, ev)
	return ev, nil
}

func (tx *memoryTx) NotifyMapChange(_ context.Context, version int64) error {
	tx.pendingNotifications = append(tx.pendingNotifications, version)
	return nil
}

// ComputeAuditRowHash computes the SHA-256 hash linking an audit log entry to prevHash.
func ComputeAuditRowHash(tenantID uuid.UUID, seq int64, actor, action, target string, diff []byte, at time.Time, prevHash []byte) []byte {
	h := sha256.New()
	h.Write(tenantID[:])
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(max(seq, 0))) // #nosec G115 -- seq clamped >= 0
	h.Write(buf[:])
	h.Write([]byte(actor))
	h.Write([]byte{0})
	h.Write([]byte(action))
	h.Write([]byte{0})
	h.Write([]byte(target))
	h.Write([]byte{0})
	h.Write(diff)
	h.Write([]byte{0})
	binary.BigEndian.PutUint64(buf[:], uint64(at.UnixNano()))
	h.Write(buf[:])
	h.Write(prevHash)
	return h.Sum(nil)
}
