package store

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vpn-ztna/vpn-ztna/internal/store/sqlcdb"
)

const defaultDBTimeout = 10 * time.Second

// PostgresStore implements Store over PostgreSQL with mandatory per-transaction RLS.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore creates a Store backed by the provided pgxpool.
func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

func (p *PostgresStore) Close() error {
	p.pool.Close()
	return nil
}

// ApplyMigrations executes all embedded *.up.sql migrations in lexical order.
func ApplyMigrations(ctx context.Context, pool *pgxpool.Pool) error {
	ctx, cancel := withDefaultDeadline(ctx, 30*time.Second)
	defer cancel()

	if _, err := pool.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`); err != nil {
		return fmt.Errorf("store: ensure schema_migrations: %w", err)
	}

	entries, err := fs.ReadDir(MigrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("store: read migrations dir: %w", err)
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".up.sql") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)

	for _, name := range files {
		var already bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`, name).Scan(&already); err != nil {
			return fmt.Errorf("store: check migration %s: %w", name, err)
		}
		if already {
			continue
		}
		sqlBytes, err := fs.ReadFile(MigrationsFS, "migrations/"+name)
		if err != nil {
			return fmt.Errorf("store: read migration %s: %w", name, err)
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			return fmt.Errorf("store: begin migration %s: %w", name, err)
		}
		if _, err := tx.Exec(ctx, string(sqlBytes)); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("store: exec migration %s: %w", name, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, name); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("store: record migration %s: %w", name, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("store: commit migration %s: %w", name, err)
		}
	}
	return nil
}

// WithTenant opens a transaction, binds app.tenant_id locally for RLS, executes fn,
// and clears app.tenant_id before committing or rolling back.
func (p *PostgresStore) WithTenant(ctx context.Context, tenantID uuid.UUID, fn func(ctx context.Context, tx TenantStore) error) error {
	if tenantID == uuid.Nil {
		return ErrInvalidTenant
	}
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()

	pgTx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("store: begin tx: %w", err)
	}
	defer func() {
		_ = pgTx.Rollback(context.WithoutCancel(ctx))
	}()

	if _, err := pgTx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenantID.String()); err != nil {
		return fmt.Errorf("store: set app.tenant_id: %w", err)
	}

	wrapped := &pgTenantStore{
		tx:       pgTx,
		q:        sqlcdb.New(pgTx),
		tenantID: tenantID,
	}
	if err := fn(ctx, wrapped); err != nil {
		return err
	}

	if _, err := pgTx.Exec(ctx, `SELECT set_config('app.tenant_id', '', true)`); err != nil {
		return fmt.Errorf("store: clear app.tenant_id: %w", err)
	}
	if err := pgTx.Commit(ctx); err != nil {
		return fmt.Errorf("store: commit tx: %w", mapPGError(err))
	}
	return nil
}

type pgTenantStore struct {
	tx       pgx.Tx
	q        *sqlcdb.Queries
	tenantID uuid.UUID
}

func toPGUUID(id uuid.UUID) pgtype.UUID {
	return pgtype.UUID{Bytes: id, Valid: true}
}

func fromPGUUID(id pgtype.UUID) uuid.UUID {
	return uuid.UUID(id.Bytes)
}

func toPGTime(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t.UTC(), Valid: true}
}

func fromTenantRow(row sqlcdb.Tenant) Tenant {
	return Tenant{
		ID:            fromPGUUID(row.ID),
		Name:          row.Name,
		Region:        row.Region,
		Plan:          row.Plan,
		OverlayCIDR:   row.OverlayCidr,
		OverlayCIDRv6: row.OverlayCidrV6,
		DNSDomain:     row.DnsDomain,
		NodeSigning:   row.NodeSigning,
		AuthMode:      row.AuthMode,
		CACertPEM:     row.CaCertPem,
		CAKeyEnc:      row.CaKeyEnc,
		MapVersion:    row.MapVersion,
		CreatedAt:     row.CreatedAt.Time,
	}
}

func fromTokenRow(row sqlcdb.EnrolmentToken) EnrolmentToken {
	var revoked *time.Time
	if row.RevokedAt.Valid {
		t := row.RevokedAt.Time
		revoked = &t
	}
	return EnrolmentToken{
		ID:        fromPGUUID(row.ID),
		TenantID:  fromPGUUID(row.TenantID),
		Hash:      row.Hash,
		Tags:      row.Tags,
		Reusable:  row.Reusable,
		MaxUses:   row.MaxUses,
		Ephemeral: row.Ephemeral,
		ExpiresAt: row.ExpiresAt.Time,
		UsedCount: row.UsedCount,
		RevokedAt: revoked,
		CreatedAt: row.CreatedAt.Time,
	}
}

func fromNodeRow(row sqlcdb.Node) Node {
	var uid *uuid.UUID
	if row.UserID.Valid {
		u := uuid.UUID(row.UserID.Bytes)
		uid = &u
	}
	return Node{
		ID:             fromPGUUID(row.ID),
		TenantID:       fromPGUUID(row.TenantID),
		UserID:         uid,
		Name:           row.Name,
		IdentityPubKey: row.IdentityPubkey,
		WGPubKey:       row.WgPubkey,
		OverlayIP:      row.OverlayIp,
		OverlayIPv6:    row.OverlayIpv6,
		OS:             row.Os,
		Posture:        row.Posture,
		RiskScore:      row.RiskScore,
		Ephemeral:      row.Ephemeral,
		Status:         row.Status,
		Endpoints:      row.Endpoints,
		LastSeen:       row.LastSeen.Time,
		CreatedAt:      row.CreatedAt.Time,
	}
}

func (s *pgTenantStore) CreateTenant(ctx context.Context, p CreateTenantParams) (Tenant, error) {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()
	authMode := p.AuthMode
	if authMode == "" {
		authMode = "external"
	}
	region := p.Region
	if region == "" {
		region = "default"
	}
	plan := p.Plan
	if plan == "" {
		plan = "core"
	}
	row, err := s.q.CreateTenant(ctx, sqlcdb.CreateTenantParams{
		ID:            toPGUUID(s.tenantID),
		Name:          p.Name,
		Region:        region,
		Plan:          plan,
		OverlayCidr:   p.OverlayCIDR,
		OverlayCidrV6: p.OverlayCIDRv6,
		DnsDomain:     p.DNSDomain,
		NodeSigning:   p.NodeSigning,
		AuthMode:      authMode,
		CaCertPem:     p.CACertPEM,
		CaKeyEnc:      p.CAKeyEnc,
	})
	if err != nil {
		return Tenant{}, fmt.Errorf("store: create tenant: %w", mapPGError(err))
	}
	return fromTenantRow(row), nil
}

func (s *pgTenantStore) GetTenant(ctx context.Context) (Tenant, error) {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()
	row, err := s.q.GetTenant(ctx, toPGUUID(s.tenantID))
	if err != nil {
		return Tenant{}, fmt.Errorf("store: get tenant: %w", mapPGError(err))
	}
	return fromTenantRow(row), nil
}

func (s *pgTenantStore) IncrementMapVersion(ctx context.Context) (int64, error) {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()
	v, err := s.q.IncrementTenantMapVersion(ctx, toPGUUID(s.tenantID))
	if err != nil {
		return 0, fmt.Errorf("store: increment map version: %w", mapPGError(err))
	}
	return v, nil
}

func (s *pgTenantStore) CreateEnrolmentToken(ctx context.Context, p CreateEnrolmentTokenParams) (EnrolmentToken, error) {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()
	id := p.ID
	if id == uuid.Nil {
		id = uuid.New()
	}
	maxUses := p.MaxUses
	if maxUses == 0 && !p.Reusable {
		maxUses = 1
	}
	tags := p.Tags
	if tags == nil {
		tags = []string{}
	}
	row, err := s.q.CreateEnrolmentToken(ctx, sqlcdb.CreateEnrolmentTokenParams{
		ID:        toPGUUID(id),
		TenantID:  toPGUUID(s.tenantID),
		Hash:      p.Hash,
		Tags:      tags,
		Reusable:  p.Reusable,
		MaxUses:   maxUses,
		Ephemeral: p.Ephemeral,
		ExpiresAt: toPGTime(p.ExpiresAt),
	})
	if err != nil {
		return EnrolmentToken{}, fmt.Errorf("store: create enrolment token: %w", mapPGError(err))
	}
	return fromTokenRow(row), nil
}

func (s *pgTenantStore) GetEnrolmentTokenByHash(ctx context.Context, hash []byte) (EnrolmentToken, error) {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()
	row, err := s.q.GetEnrolmentTokenByHash(ctx, hash)
	if err != nil {
		return EnrolmentToken{}, fmt.Errorf("store: get enrolment token: %w", mapPGError(err))
	}
	return fromTokenRow(row), nil
}

func (s *pgTenantStore) ConsumeEnrolmentToken(ctx context.Context, id uuid.UUID, now time.Time) (EnrolmentToken, error) {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()
	row, err := s.q.ConsumeEnrolmentToken(ctx, sqlcdb.ConsumeEnrolmentTokenParams{
		ID:        toPGUUID(id),
		ExpiresAt: toPGTime(now),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return EnrolmentToken{}, ErrTokenInvalid
		}
		return EnrolmentToken{}, fmt.Errorf("store: consume enrolment token: %w", mapPGError(err))
	}
	return fromTokenRow(row), nil
}

func (s *pgTenantStore) ListEnrolmentTokens(ctx context.Context, afterID uuid.UUID, limit int32) ([]EnrolmentToken, error) {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.q.ListEnrolmentTokens(ctx, sqlcdb.ListEnrolmentTokensParams{
		ID:    toPGUUID(afterID),
		Limit: limit,
	})
	if err != nil {
		return nil, fmt.Errorf("store: list enrolment tokens: %w", mapPGError(err))
	}
	out := make([]EnrolmentToken, 0, len(rows))
	for _, r := range rows {
		out = append(out, fromTokenRow(r))
	}
	return out, nil
}

func (s *pgTenantStore) CreateNode(ctx context.Context, p CreateNodeParams) (Node, error) {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()
	id := p.ID
	if id == uuid.Nil {
		id = uuid.New()
	}
	status := p.Status
	if status == "" {
		status = "online"
	}
	posture := p.Posture
	if len(posture) == 0 {
		posture = []byte("{}")
	}
	endpoints := p.Endpoints
	if endpoints == nil {
		endpoints = []string{}
	}
	var userID pgtype.UUID
	if p.UserID != nil {
		userID = toPGUUID(*p.UserID)
	}
	row, err := s.q.CreateNode(ctx, sqlcdb.CreateNodeParams{
		ID:             toPGUUID(id),
		TenantID:       toPGUUID(s.tenantID),
		UserID:         userID,
		Name:           p.Name,
		IdentityPubkey: p.IdentityPubKey,
		WgPubkey:       p.WGPubKey,
		OverlayIp:      p.OverlayIP,
		OverlayIpv6:    p.OverlayIPv6,
		Os:             p.OS,
		Posture:        posture,
		RiskScore:      p.RiskScore,
		Ephemeral:      p.Ephemeral,
		Status:         status,
		Endpoints:      endpoints,
		LastSeen:       toPGTime(p.LastSeen),
	})
	if err != nil {
		return Node{}, fmt.Errorf("store: create node: %w", mapPGError(err))
	}
	return fromNodeRow(row), nil
}

func (s *pgTenantStore) GetNode(ctx context.Context, id uuid.UUID) (Node, error) {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()
	row, err := s.q.GetNode(ctx, toPGUUID(id))
	if err != nil {
		return Node{}, fmt.Errorf("store: get node: %w", mapPGError(err))
	}
	return fromNodeRow(row), nil
}

func (s *pgTenantStore) GetNodeByName(ctx context.Context, name string) (Node, error) {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()
	row, err := s.q.GetNodeByName(ctx, name)
	if err != nil {
		return Node{}, fmt.Errorf("store: get node by name: %w", mapPGError(err))
	}
	return fromNodeRow(row), nil
}

func (s *pgTenantStore) ListNodes(ctx context.Context, afterID uuid.UUID, limit int32) ([]Node, error) {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.q.ListNodes(ctx, sqlcdb.ListNodesParams{
		ID:    toPGUUID(afterID),
		Limit: limit,
	})
	if err != nil {
		return nil, fmt.Errorf("store: list nodes: %w", mapPGError(err))
	}
	out := make([]Node, 0, len(rows))
	for _, r := range rows {
		out = append(out, fromNodeRow(r))
	}
	return out, nil
}

func (s *pgTenantStore) ListAllActiveNodes(ctx context.Context) ([]Node, error) {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()
	rows, err := s.q.ListAllActiveNodes(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: list active nodes: %w", mapPGError(err))
	}
	out := make([]Node, 0, len(rows))
	for _, r := range rows {
		out = append(out, fromNodeRow(r))
	}
	return out, nil
}

func (s *pgTenantStore) ListUsedOverlayIPs(ctx context.Context) ([]OverlayIPPair, error) {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()
	rows, err := s.q.ListUsedOverlayIPs(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: list used overlay ips: %w", mapPGError(err))
	}
	out := make([]OverlayIPPair, 0, len(rows))
	for _, r := range rows {
		a4, err := netip.ParseAddr(strings.Split(r.OverlayIp, "/")[0])
		if err != nil {
			return nil, fmt.Errorf("store: parse overlay_ip: %w", err)
		}
		a6, err := netip.ParseAddr(strings.Split(r.OverlayIpv6, "/")[0])
		if err != nil {
			return nil, fmt.Errorf("store: parse overlay_ipv6: %w", err)
		}
		out = append(out, OverlayIPPair{IPv4: a4, IPv6: a6})
	}
	return out, nil
}

func (s *pgTenantStore) UpdateNodeHeartbeat(ctx context.Context, id uuid.UUID, endpoints []string, lastSeen time.Time) (Node, error) {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()
	if endpoints == nil {
		endpoints = []string{}
	}
	row, err := s.q.UpdateNodeHeartbeat(ctx, sqlcdb.UpdateNodeHeartbeatParams{
		ID:        toPGUUID(id),
		Endpoints: endpoints,
		LastSeen:  toPGTime(lastSeen),
	})
	if err != nil {
		return Node{}, fmt.Errorf("store: update node heartbeat: %w", mapPGError(err))
	}
	return fromNodeRow(row), nil
}

func (s *pgTenantStore) MarkNodeOffline(ctx context.Context, id uuid.UUID) (Node, error) {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()
	row, err := s.q.MarkNodeOffline(ctx, toPGUUID(id))
	if err != nil {
		return Node{}, fmt.Errorf("store: mark node offline: %w", mapPGError(err))
	}
	return fromNodeRow(row), nil
}

func (s *pgTenantStore) UpdateNodeWGKey(ctx context.Context, id uuid.UUID, newWGPubKey []byte) (Node, error) {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()
	row, err := s.q.UpdateNodeWGKey(ctx, sqlcdb.UpdateNodeWGKeyParams{
		ID:       toPGUUID(id),
		WgPubkey: newWGPubKey,
	})
	if err != nil {
		return Node{}, fmt.Errorf("store: update node wg key: %w", mapPGError(err))
	}
	return fromNodeRow(row), nil
}

func (s *pgTenantStore) UpsertTag(ctx context.Context, name string) (Tag, error) {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()
	row, err := s.q.UpsertTag(ctx, sqlcdb.UpsertTagParams{
		ID:       toPGUUID(uuid.New()),
		TenantID: toPGUUID(s.tenantID),
		Name:     name,
	})
	if err != nil {
		return Tag{}, fmt.Errorf("store: upsert tag: %w", mapPGError(err))
	}
	return Tag{ID: fromPGUUID(row.ID), TenantID: fromPGUUID(row.TenantID), Name: row.Name}, nil
}

func (s *pgTenantStore) AttachNodeTag(ctx context.Context, nodeID, tagID uuid.UUID) error {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()
	if err := s.q.AttachNodeTag(ctx, sqlcdb.AttachNodeTagParams{
		TenantID: toPGUUID(s.tenantID),
		NodeID:   toPGUUID(nodeID),
		TagID:    toPGUUID(tagID),
	}); err != nil {
		return fmt.Errorf("store: attach node tag: %w", mapPGError(err))
	}
	return nil
}

func (s *pgTenantStore) ListNodeTagNames(ctx context.Context) (map[uuid.UUID][]string, error) {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()
	rows, err := s.q.ListNodeTagNames(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: list node tag names: %w", mapPGError(err))
	}
	out := make(map[uuid.UUID][]string)
	for _, r := range rows {
		nid := fromPGUUID(r.NodeID)
		out[nid] = append(out[nid], r.Name)
	}
	return out, nil
}

func (s *pgTenantStore) AppendAuditLog(ctx context.Context, p AppendAuditLogParams) (AuditLogEntry, error) {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()

	var prevSeq int64
	var prevHash []byte
	latest, err := s.q.GetLatestAuditHash(ctx)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return AuditLogEntry{}, fmt.Errorf("store: read latest audit hash: %w", mapPGError(err))
		}
	} else {
		prevSeq = latest.Seq
		prevHash = latest.RowHash
	}

	seq := prevSeq + 1
	diff := p.Diff
	if len(diff) == 0 {
		diff = []byte("{}")
	}
	at := p.At.UTC()
	rowHash := ComputeAuditRowHash(s.tenantID, seq, p.Actor, p.Action, p.Target, diff, at, prevHash)
	row, err := s.q.InsertAuditLog(ctx, sqlcdb.InsertAuditLogParams{
		ID:       toPGUUID(uuid.New()),
		TenantID: toPGUUID(s.tenantID),
		Seq:      seq,
		Actor:    p.Actor,
		Action:   p.Action,
		Target:   p.Target,
		Diff:     diff,
		At:       toPGTime(at),
		PrevHash: prevHash,
		RowHash:  rowHash,
	})
	if err != nil {
		return AuditLogEntry{}, fmt.Errorf("store: insert audit log: %w", mapPGError(err))
	}
	return AuditLogEntry{
		ID:       fromPGUUID(row.ID),
		TenantID: fromPGUUID(row.TenantID),
		Seq:      row.Seq,
		Actor:    row.Actor,
		Action:   row.Action,
		Target:   row.Target,
		Diff:     row.Diff,
		At:       row.At.Time,
		PrevHash: row.PrevHash,
		RowHash:  row.RowHash,
	}, nil
}

func (s *pgTenantStore) ListAuditLog(ctx context.Context, afterSeq int64, limit int32) ([]AuditLogEntry, error) {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.q.ListAuditLog(ctx, sqlcdb.ListAuditLogParams{
		Seq:   afterSeq,
		Limit: limit,
	})
	if err != nil {
		return nil, fmt.Errorf("store: list audit log: %w", mapPGError(err))
	}
	out := make([]AuditLogEntry, 0, len(rows))
	for _, r := range rows {
		out = append(out, AuditLogEntry{
			ID:       fromPGUUID(r.ID),
			TenantID: fromPGUUID(r.TenantID),
			Seq:      r.Seq,
			Actor:    r.Actor,
			Action:   r.Action,
			Target:   r.Target,
			Diff:     r.Diff,
			At:       r.At.Time,
			PrevHash: r.PrevHash,
			RowHash:  r.RowHash,
		})
	}
	return out, nil
}

func (s *pgTenantStore) InsertOutboxEvent(ctx context.Context, eventType string, payload []byte, now time.Time) (OutboxEvent, error) {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()
	row, err := s.q.InsertOutboxEvent(ctx, sqlcdb.InsertOutboxEventParams{
		ID:        toPGUUID(uuid.New()),
		TenantID:  toPGUUID(s.tenantID),
		EventType: eventType,
		Payload:   payload,
		CreatedAt: toPGTime(now),
	})
	if err != nil {
		return OutboxEvent{}, fmt.Errorf("store: insert outbox: %w", mapPGError(err))
	}
	return OutboxEvent{
		ID:        fromPGUUID(row.ID),
		TenantID:  fromPGUUID(row.TenantID),
		EventType: row.EventType,
		Payload:   row.Payload,
		CreatedAt: row.CreatedAt.Time,
	}, nil
}

func (s *pgTenantStore) NotifyMapChange(ctx context.Context, version int64) error {
	ctx, cancel := withDefaultDeadline(ctx, defaultDBTimeout)
	defer cancel()
	payload := fmt.Sprintf("%s:%d", s.tenantID.String(), version)
	if _, err := s.tx.Exec(ctx, `SELECT pg_notify('ztna_map_changes', $1)`, payload); err != nil {
		return fmt.Errorf("store: pg_notify: %w", mapPGError(err))
	}
	return nil
}

func mapPGError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			return ErrConflict
		case "42501":
			return ErrPermissionDenied
		}
	}
	return err
}

func withDefaultDeadline(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d)
}
