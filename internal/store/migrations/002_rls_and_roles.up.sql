-- 002_rls_and_roles.up.sql
-- Enables mandatory Row-Level Security (RLS) on every table and restricts
-- the application role from bypassing RLS or modifying/deleting audit_log rows.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ztna_app') THEN
        CREATE ROLE ztna_app LOGIN PASSWORD 'ztna_app_dev' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    ELSE
        ALTER ROLE ztna_app NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO ztna_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ztna_app;

-- audit_log is strictly insert-only for the application role.
REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM ztna_app;

-- Apply RLS + FORCE RLS on every table using app.tenant_id.
DO $$
DECLARE
    tbl TEXT;
    tables TEXT[] := ARRAY[
        'tenants',
        'idp_connections',
        'users',
        'groups',
        'group_members',
        'nodes',
        'tags',
        'node_tags',
        'tag_owners',
        'sites',
        'node_roles',
        'resources',
        'dns_records',
        'posture_rules',
        'policies',
        'policy_versions',
        'policy_tests',
        'enrolment_tokens',
        'sessions',
        'admin_roles',
        'admin_assignments',
        'audit_log',
        'outbox'
    ];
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
