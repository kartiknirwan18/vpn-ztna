// Package store implements tenant-isolated PostgreSQL persistence and an in-memory fake for tests.
package store

import (
	"context"
	"embed"
	"errors"
	"net/netip"
	"time"

	"github.com/google/uuid"
)

// MigrationsFS holds the numbered forward-only SQL migrations.
//
//go:embed migrations/*.sql
var MigrationsFS embed.FS

var (
	ErrNotFound         = errors.New("store: record not found")
	ErrConflict         = errors.New("store: unique constraint conflict")
	ErrInvalidTenant    = errors.New("store: invalid or missing tenant id")
	ErrTokenInvalid     = errors.New("store: enrolment token invalid, expired, or exhausted")
	ErrImmutable        = errors.New("store: audit_log is insert-only")
	ErrPermissionDenied = errors.New("store: permission denied")
)

// Store is the top-level persistence boundary. All queries run inside WithTenant.
type Store interface {
	WithTenant(ctx context.Context, tenantID uuid.UUID, fn func(ctx context.Context, tx TenantStore) error) error
	Close() error
}

// TenantStore provides tenant-scoped database operations within an active transaction.
type TenantStore interface {
	CreateTenant(ctx context.Context, params CreateTenantParams) (Tenant, error)
	GetTenant(ctx context.Context) (Tenant, error)
	IncrementMapVersion(ctx context.Context) (int64, error)

	CreateEnrolmentToken(ctx context.Context, params CreateEnrolmentTokenParams) (EnrolmentToken, error)
	GetEnrolmentTokenByHash(ctx context.Context, hash []byte) (EnrolmentToken, error)
	ConsumeEnrolmentToken(ctx context.Context, id uuid.UUID, now time.Time) (EnrolmentToken, error)
	ListEnrolmentTokens(ctx context.Context, afterID uuid.UUID, limit int32) ([]EnrolmentToken, error)

	CreateNode(ctx context.Context, params CreateNodeParams) (Node, error)
	GetNode(ctx context.Context, id uuid.UUID) (Node, error)
	GetNodeByName(ctx context.Context, name string) (Node, error)
	ListNodes(ctx context.Context, afterID uuid.UUID, limit int32) ([]Node, error)
	ListAllActiveNodes(ctx context.Context) ([]Node, error)
	ListUsedOverlayIPs(ctx context.Context) ([]OverlayIPPair, error)
	UpdateNodeHeartbeat(ctx context.Context, id uuid.UUID, endpoints []string, lastSeen time.Time) (Node, error)
	MarkNodeOffline(ctx context.Context, id uuid.UUID) (Node, error)
	UpdateNodeWGKey(ctx context.Context, id uuid.UUID, newWGPubKey []byte) (Node, error)

	UpsertTag(ctx context.Context, name string) (Tag, error)
	AttachNodeTag(ctx context.Context, nodeID, tagID uuid.UUID) error
	ListNodeTagNames(ctx context.Context) (map[uuid.UUID][]string, error)

	AppendAuditLog(ctx context.Context, params AppendAuditLogParams) (AuditLogEntry, error)
	ListAuditLog(ctx context.Context, afterSeq int64, limit int32) ([]AuditLogEntry, error)

	InsertOutboxEvent(ctx context.Context, eventType string, payload []byte, now time.Time) (OutboxEvent, error)
	NotifyMapChange(ctx context.Context, version int64) error
}

type Tenant struct {
	ID            uuid.UUID
	Name          string
	Region        string
	Plan          string
	OverlayCIDR   netip.Prefix
	OverlayCIDRv6 netip.Prefix
	DNSDomain     string
	NodeSigning   bool
	AuthMode      string
	CACertPEM     []byte
	CAKeyEnc      []byte
	MapVersion    int64
	CreatedAt     time.Time
}

type CreateTenantParams struct {
	Name          string
	Region        string
	Plan          string
	OverlayCIDR   netip.Prefix
	OverlayCIDRv6 netip.Prefix
	DNSDomain     string
	NodeSigning   bool
	AuthMode      string
	CACertPEM     []byte
	CAKeyEnc      []byte
}

type EnrolmentToken struct {
	ID        uuid.UUID
	TenantID  uuid.UUID
	Hash      []byte
	Tags      []string
	Reusable  bool
	MaxUses   int32
	Ephemeral bool
	ExpiresAt time.Time
	UsedCount int32
	RevokedAt *time.Time
	CreatedAt time.Time
}

type CreateEnrolmentTokenParams struct {
	ID        uuid.UUID
	Hash      []byte
	Tags      []string
	Reusable  bool
	MaxUses   int32
	Ephemeral bool
	ExpiresAt time.Time
	CreatedAt time.Time
}

type Node struct {
	ID             uuid.UUID
	TenantID       uuid.UUID
	UserID         *uuid.UUID
	Name           string
	IdentityPubKey []byte
	WGPubKey       []byte
	OverlayIP      netip.Addr
	OverlayIPv6    netip.Addr
	OS             string
	Posture        []byte
	RiskScore      int32
	Ephemeral      bool
	Status         string
	Endpoints      []string
	LastSeen       time.Time
	CreatedAt      time.Time
}

type CreateNodeParams struct {
	ID             uuid.UUID
	UserID         *uuid.UUID
	Name           string
	IdentityPubKey []byte
	WGPubKey       []byte
	OverlayIP      netip.Addr
	OverlayIPv6    netip.Addr
	OS             string
	Posture        []byte
	RiskScore      int32
	Ephemeral      bool
	Status         string
	Endpoints      []string
	LastSeen       time.Time
}

type OverlayIPPair struct {
	IPv4 netip.Addr
	IPv6 netip.Addr
}

type Tag struct {
	ID       uuid.UUID
	TenantID uuid.UUID
	Name     string
}

type AuditLogEntry struct {
	ID       uuid.UUID
	TenantID uuid.UUID
	Seq      int64
	Actor    string
	Action   string
	Target   string
	Diff     []byte
	At       time.Time
	PrevHash []byte
	RowHash  []byte
}

type AppendAuditLogParams struct {
	Actor  string
	Action string
	Target string
	Diff   []byte
	At     time.Time
}

type OutboxEvent struct {
	ID        uuid.UUID
	TenantID  uuid.UUID
	EventType string
	Payload   []byte
	CreatedAt time.Time
}
