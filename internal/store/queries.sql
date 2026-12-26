-- queries.sql
-- Hand-written SQL queries compiled by sqlc. Every query runs inside WithTenant()
-- where PostgreSQL RLS enforces app.tenant_id.

-- name: CreateTenant :one
INSERT INTO tenants (
    id, tenant_id, name, region, plan, overlay_cidr, overlay_cidr_v6, dns_domain,
    node_signing, auth_mode, ca_cert_pem, ca_key_enc
) VALUES (
    $1, $1, $2, $3, $4, $5, $6, $7,
    $8, $9, $10, $11
)
RETURNING *;

-- name: GetTenant :one
SELECT * FROM tenants WHERE id = $1 LIMIT 1;

-- name: IncrementTenantMapVersion :one
UPDATE tenants
SET map_version = map_version + 1
WHERE id = $1
RETURNING map_version;

-- name: CreateEnrolmentToken :one
INSERT INTO enrolment_tokens (
    id, tenant_id, hash, tags, reusable, max_uses, ephemeral, expires_at
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8
)
RETURNING *;

-- name: GetEnrolmentTokenByHash :one
SELECT * FROM enrolment_tokens
WHERE hash = $1
LIMIT 1;

-- name: ConsumeEnrolmentToken :one
UPDATE enrolment_tokens
SET used_count = used_count + 1
WHERE id = $1
  AND revoked_at IS NULL
  AND expires_at > $2
  AND (
    (reusable = FALSE AND used_count = 0)
    OR (reusable = TRUE AND (max_uses <= 0 OR used_count < max_uses))
  )
RETURNING *;

-- name: ListEnrolmentTokens :many
SELECT * FROM enrolment_tokens
WHERE id > $1
ORDER BY id ASC
LIMIT $2;

-- name: CreateNode :one
INSERT INTO nodes (
    id, tenant_id, user_id, name, identity_pubkey, wg_pubkey,
    overlay_ip, overlay_ipv6, os, posture, risk_score, ephemeral, status, endpoints, last_seen
) VALUES (
    $1, $2, $3, $4, $5, $6,
    $7, $8, $9, $10, $11, $12, $13, $14, $15
)
RETURNING *;

-- name: GetNode :one
SELECT * FROM nodes WHERE id = $1 LIMIT 1;

-- name: GetNodeByName :one
SELECT * FROM nodes WHERE name = $1 LIMIT 1;

-- name: ListNodes :many
SELECT * FROM nodes
WHERE id > $1
ORDER BY id ASC
LIMIT $2;

-- name: ListAllActiveNodes :many
SELECT * FROM nodes
WHERE status <> 'revoked'
ORDER BY id ASC;

-- name: ListUsedOverlayIPs :many
SELECT overlay_ip::text AS overlay_ip, overlay_ipv6::text AS overlay_ipv6
FROM nodes
ORDER BY id ASC;

-- name: UpdateNodeHeartbeat :one
UPDATE nodes
SET status = 'online',
    endpoints = $2,
    last_seen = $3
WHERE id = $1 AND status <> 'revoked' AND status <> 'isolated'
RETURNING *;

-- name: MarkNodeOffline :one
UPDATE nodes
SET status = 'offline'
WHERE id = $1 AND status = 'online'
RETURNING *;

-- name: UpdateNodeWGKey :one
UPDATE nodes
SET wg_pubkey = $2
WHERE id = $1
RETURNING *;

-- name: UpsertTag :one
INSERT INTO tags (id, tenant_id, name)
VALUES ($1, $2, $3)
ON CONFLICT (tenant_id, name) DO UPDATE SET name = EXCLUDED.name
RETURNING *;

-- name: AttachNodeTag :exec
INSERT INTO node_tags (tenant_id, node_id, tag_id)
VALUES ($1, $2, $3)
ON CONFLICT DO NOTHING;

-- name: ListNodeTagNames :many
SELECT nt.node_id, t.name
FROM node_tags nt
JOIN tags t ON t.id = nt.tag_id
ORDER BY nt.node_id ASC, t.name ASC;

-- name: GetLatestAuditHash :one
SELECT seq, row_hash FROM audit_log
ORDER BY seq DESC
LIMIT 1;

-- name: InsertAuditLog :one
INSERT INTO audit_log (
    id, tenant_id, seq, actor, action, target, diff, at, prev_hash, row_hash
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10
)
RETURNING *;

-- name: ListAuditLog :many
SELECT * FROM audit_log
WHERE seq > $1
ORDER BY seq ASC
LIMIT $2;

-- name: InsertOutboxEvent :one
INSERT INTO outbox (id, tenant_id, event_type, payload, created_at)
VALUES ($1, $2, $3, $4, $5)
RETURNING *;
