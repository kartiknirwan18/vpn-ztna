-- 001_initial_schema.up.sql
-- Forward-only initial schema for the VPN + ZTNA control plane.
-- Every table carries a non-null tenant_id enforced by PostgreSQL row-level security.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE tenants (
    id              UUID PRIMARY KEY,
    tenant_id       UUID NOT NULL UNIQUE CHECK (tenant_id = id),
    name            TEXT NOT NULL,
    region          TEXT NOT NULL DEFAULT 'default',
    plan            TEXT NOT NULL DEFAULT 'core',
    overlay_cidr    CIDR NOT NULL,
    overlay_cidr_v6 CIDR NOT NULL,
    dns_domain      TEXT NOT NULL,
    node_signing    BOOLEAN NOT NULL DEFAULT FALSE,
    auth_mode       TEXT NOT NULL DEFAULT 'external' CHECK (auth_mode IN ('external', 'built-in')),
    ca_cert_pem     BYTEA NOT NULL DEFAULT ''::bytea,
    ca_key_enc      BYTEA NOT NULL DEFAULT ''::bytea,
    map_version     BIGINT NOT NULL DEFAULT 1,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE idp_connections (
    id               UUID PRIMARY KEY,
    tenant_id        UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    type             TEXT NOT NULL CHECK (type IN ('oidc', 'saml')),
    issuer           TEXT NOT NULL,
    client_id        TEXT NOT NULL,
    encrypted_secret BYTEA NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_idp_connections_tenant ON idp_connections(tenant_id, id);

CREATE TABLE users (
    id          UUID PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    external_id TEXT NOT NULL,
    email       TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'deleted')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, email)
);
CREATE INDEX idx_users_tenant_external ON users(tenant_id, external_id);

CREATE TABLE groups (
    id         UUID PRIMARY KEY,
    tenant_id  UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);

CREATE TABLE group_members (
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    group_id  UUID NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    user_id   UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (tenant_id, group_id, user_id)
);

CREATE TABLE nodes (
    id              UUID PRIMARY KEY,
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id         UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    name            TEXT NOT NULL,
    identity_pubkey BYTEA NOT NULL,
    wg_pubkey       BYTEA NOT NULL,
    overlay_ip      INET NOT NULL,
    overlay_ipv6    INET NOT NULL,
    os              TEXT NOT NULL DEFAULT '',
    posture         JSONB NOT NULL DEFAULT '{}'::jsonb,
    risk_score      INTEGER NOT NULL DEFAULT 0 CHECK (risk_score >= 0 AND risk_score <= 100),
    ephemeral       BOOLEAN NOT NULL DEFAULT FALSE,
    status          TEXT NOT NULL DEFAULT 'online' CHECK (status IN ('online', 'offline', 'isolated', 'revoked')),
    endpoints       TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    last_seen       TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name),
    UNIQUE (tenant_id, overlay_ip),
    UNIQUE (tenant_id, overlay_ipv6),
    UNIQUE (tenant_id, identity_pubkey),
    UNIQUE (tenant_id, wg_pubkey)
);
CREATE INDEX idx_nodes_tenant_status ON nodes(tenant_id, status, id);

CREATE TABLE tags (
    id        UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name      TEXT NOT NULL,
    UNIQUE (tenant_id, name)
);

CREATE TABLE node_tags (
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    node_id   UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    tag_id    UUID NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
    PRIMARY KEY (tenant_id, node_id, tag_id)
);

CREATE TABLE tag_owners (
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    tag_id    UUID NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
    principal TEXT NOT NULL,
    PRIMARY KEY (tenant_id, tag_id, principal)
);

CREATE TABLE sites (
    id        UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name      TEXT NOT NULL,
    UNIQUE (tenant_id, name)
);

CREATE TABLE node_roles (
    id          UUID PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    node_id     UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    role        TEXT NOT NULL CHECK (role IN ('subnet_router', 'exit_node', 'connector', 'relay')),
    routes      TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    site_id     UUID NULL REFERENCES sites(id) ON DELETE SET NULL,
    approved_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    approved_at TIMESTAMPTZ NULL
);
CREATE INDEX idx_node_roles_tenant_node ON node_roles(tenant_id, node_id);

CREATE TABLE resources (
    id        UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    site_id   UUID NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    type      TEXT NOT NULL CHECK (type IN ('subnet', 'host', 'application', 'web')),
    address   TEXT NOT NULL,
    ports     TEXT NOT NULL DEFAULT '',
    protocol  TEXT NOT NULL DEFAULT 'tcp'
);
CREATE INDEX idx_resources_tenant_site ON resources(tenant_id, site_id, id);

CREATE TABLE dns_records (
    id          UUID PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    node_id     UUID NULL REFERENCES nodes(id) ON DELETE CASCADE,
    resource_id UUID NULL REFERENCES resources(id) ON DELETE CASCADE,
    UNIQUE (tenant_id, name)
);

CREATE TABLE posture_rules (
    id         UUID PRIMARY KEY,
    tenant_id  UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    expression TEXT NOT NULL,
    UNIQUE (tenant_id, name)
);

CREATE TABLE policies (
    id        UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name      TEXT NOT NULL,
    enabled   BOOLEAN NOT NULL DEFAULT TRUE,
    mode      TEXT NOT NULL DEFAULT 'enforce' CHECK (mode IN ('report-only', 'enforce')),
    UNIQUE (tenant_id, name)
);

CREATE TABLE policy_versions (
    id         UUID PRIMARY KEY,
    tenant_id  UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    policy_id  UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    version    INTEGER NOT NULL,
    cedar_text TEXT NOT NULL,
    author     TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, policy_id, version)
);

CREATE TABLE policy_tests (
    id          UUID PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    policy_id   UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    source      TEXT NOT NULL,
    destination TEXT NOT NULL,
    expect      TEXT NOT NULL CHECK (expect IN ('allow', 'deny'))
);

CREATE TABLE enrolment_tokens (
    id         UUID PRIMARY KEY,
    tenant_id  UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    hash       BYTEA NOT NULL,
    tags       TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    reusable   BOOLEAN NOT NULL DEFAULT FALSE,
    max_uses   INTEGER NOT NULL DEFAULT 1,
    ephemeral  BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_count INTEGER NOT NULL DEFAULT 0,
    revoked_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, hash)
);

CREATE TABLE sessions (
    id         UUID PRIMARY KEY,
    tenant_id  UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    node_id    UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    mfa_method TEXT NOT NULL DEFAULT 'external' CHECK (mfa_method IN ('passkey', 'totp', 'external')),
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    mfa_at     TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL
);
CREATE INDEX idx_sessions_tenant_node ON sessions(tenant_id, node_id, expires_at);

CREATE TABLE admin_roles (
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    role        TEXT NOT NULL,
    permissions TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    PRIMARY KEY (tenant_id, role)
);

CREATE TABLE admin_assignments (
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id   UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role      TEXT NOT NULL,
    PRIMARY KEY (tenant_id, user_id, role),
    FOREIGN KEY (tenant_id, role) REFERENCES admin_roles(tenant_id, role) ON DELETE CASCADE
);

-- audit_log is insert-only and hash-chained per tenant.
CREATE TABLE audit_log (
    id        UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    seq       BIGINT NOT NULL,
    actor     TEXT NOT NULL,
    action    TEXT NOT NULL,
    target    TEXT NOT NULL,
    diff      JSONB NOT NULL DEFAULT '{}'::jsonb,
    at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    prev_hash BYTEA NOT NULL,
    row_hash  BYTEA NOT NULL,
    UNIQUE (tenant_id, seq)
);
CREATE INDEX idx_audit_log_tenant_at ON audit_log(tenant_id, at DESC, id);

CREATE TABLE outbox (
    id           UUID PRIMARY KEY,
    tenant_id    UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    event_type   TEXT NOT NULL,
    payload      JSONB NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    published_at TIMESTAMPTZ NULL
);
CREATE INDEX idx_outbox_tenant_unpublished ON outbox(tenant_id, created_at) WHERE published_at IS NULL;
