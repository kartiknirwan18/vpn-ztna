-- 003_builtin_auth_delta.up.sql
-- Adds tables for built-in sign-in with mandatory MFA (2026-12-08 delta).

CREATE TABLE local_credentials (
    user_id             UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    password_hash       TEXT NOT NULL,
    password_changed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    failed_count        INTEGER NOT NULL DEFAULT 0,
    locked_until        TIMESTAMPTZ NULL
);

CREATE TABLE mfa_factors (
    id               UUID PRIMARY KEY,
    tenant_id        UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    type             TEXT NOT NULL CHECK (type IN ('passkey', 'totp')),
    name             TEXT NOT NULL,
    credential_id    BYTEA NULL,
    public_key       BYTEA NULL,
    sign_count       BIGINT NOT NULL DEFAULT 0,
    encrypted_secret BYTEA NULL,
    last_totp_step   BIGINT NOT NULL DEFAULT 0,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at     TIMESTAMPTZ NULL
);
CREATE INDEX idx_mfa_factors_tenant_user ON mfa_factors(tenant_id, user_id);

CREATE TABLE recovery_codes (
    id        UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id   UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash BYTEA NOT NULL,
    used_at   TIMESTAMPTZ NULL
);
CREATE INDEX idx_recovery_codes_tenant_user ON recovery_codes(tenant_id, user_id);

CREATE TABLE invites (
    id          UUID PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    email       TEXT NOT NULL,
    token_hash  BYTEA NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    accepted_at TIMESTAMPTZ NULL,
    invited_by  UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    UNIQUE (tenant_id, token_hash)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON local_credentials, mfa_factors, recovery_codes, invites TO ztna_app;

DO $$
DECLARE
    tbl TEXT;
    tables TEXT[] := ARRAY['local_credentials', 'mfa_factors', 'recovery_codes', 'invites'];
BEGIN
    FOREACH tbl IN ARRAY tables LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY;', tbl);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY;', tbl);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I;', tbl);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I USING (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid) WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid);',
            tbl
        );
    END LOOP;
END
$$;
