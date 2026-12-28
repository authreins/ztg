-- Roles belong to the whole server, not to one database, so they may already exist.
-- Migrate gives the two login roles their passwords.
DO $$
DECLARE
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['ztg_app', 'ztg_outbox_relay', 'ztg_tenant_lookup'] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
            EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE', r);
        END IF;
    END LOOP;
END
$$;

-- Foreign keys always include tenant_id. Postgres checks them without row-level
-- security, so a plain ID would let one tenant point at another tenant's row.

CREATE TABLE tenants (
    id              uuid PRIMARY KEY,
    slug            text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    name            text NOT NULL,
    status          text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    -- The tenant puts this in its AWS role's trust policy. ZTG picks it, never the
    -- tenant, or one tenant could claim another's.
    aws_external_id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
    tenant_id     uuid NOT NULL REFERENCES tenants (id),
    id            uuid NOT NULL,
    email         text NOT NULL CHECK (email = lower(email)),
    role          text NOT NULL CHECK (role IN ('admin', 'approver', 'viewer')),
    -- NULL for a user who signs in through another ext.AuthProvider.
    password_hash text,
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, email)
);

CREATE TABLE connectors (
    tenant_id       uuid NOT NULL REFERENCES tenants (id),
    id              uuid NOT NULL,
    slug            text NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    kind            text NOT NULL CHECK (kind IN ('mcp', 'openapi')),
    -- No user info, query or fragment, because API keys are sometimes put there.
    base_url        text NOT NULL CHECK (base_url ~ '^https?://[^/@?#[:space:]]+(/[^@?#[:space:]]*)?$'),
    -- The name of a built-in Connector Profile. Without one, no attributes are known
    -- and every tool counts as a write.
    profile         text,
    secret_provider text NOT NULL CHECK (secret_provider IN ('aws_secrets_manager', 'local_env', 'mock_sandbox')),
    -- Where the secret lives, never the secret. The check below accepts only an ARN or
    -- a variable name, so an API key pasted here by mistake is refused.
    secret_ref      text,
    aws_role_arn    text CHECK (aws_role_arn ~ '^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$'),
    lockfile_json   jsonb NOT NULL DEFAULT '{}',
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, slug),
    CONSTRAINT secret_ref_is_a_pointer CHECK (
        CASE secret_provider
            WHEN 'aws_secrets_manager' THEN
                aws_role_arn IS NOT NULL AND secret_ref IS NOT NULL
                AND secret_ref ~ '^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@!-]+$'
            WHEN 'local_env' THEN
                aws_role_arn IS NULL AND secret_ref IS NOT NULL AND secret_ref ~ '^ZTG_SECRET_[A-Z0-9_]+$'
            ELSE aws_role_arn IS NULL AND secret_ref IS NULL
        END
    )
);

-- Every pack an agent can use. The starter packs in the binary are only templates: a
-- tenant copies one here and may then edit it, so an upgrade never changes its rules.
CREATE TABLE policy_packs (
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    id          uuid NOT NULL,
    name        text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    source_yaml text NOT NULL,
    -- The starter pack this was copied from, and the hash of that version. The hash shows
    -- whether the tenant has edited its copy and whether a newer version exists.
    template        text,
    template_sha256 text CHECK (template_sha256 ~ '^[0-9a-f]{64}$'),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, name),
    CHECK ((template IS NULL) = (template_sha256 IS NULL))
);

CREATE TABLE agents (
    tenant_id      uuid NOT NULL REFERENCES tenants (id),
    id             uuid NOT NULL,
    slug           text NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    name           text NOT NULL,
    caller_mode    text NOT NULL CHECK (caller_mode IN ('single_owner', 'shared_bot', 'autonomous')),
    mode           text NOT NULL DEFAULT 'ENFORCE' CHECK (mode IN ('ENFORCE', 'SHADOW')),
    -- Seconds: 30 days by default, 15 minutes to 90 days.
    max_token_ttl  integer NOT NULL DEFAULT 2592000 CHECK (max_token_ttl BETWEEN 900 AND 7776000),
    overrides_yaml text,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, slug)
);

CREATE TABLE agent_pack_attachments (
    tenant_id uuid NOT NULL,
    agent_id  uuid NOT NULL,
    pack_id   uuid NOT NULL,
    PRIMARY KEY (tenant_id, agent_id, pack_id),
    FOREIGN KEY (tenant_id, agent_id) REFERENCES agents (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, pack_id) REFERENCES policy_packs (tenant_id, id)
);

-- One row per tenant, locked while a new version is built.
CREATE TABLE tenant_policy_state (
    tenant_id       uuid PRIMARY KEY REFERENCES tenants (id),
    active_version  bigint NOT NULL DEFAULT 0,
    guardrails_yaml text
);

CREATE TABLE policy_versions (
    tenant_id     uuid NOT NULL REFERENCES tenants (id),
    version       bigint NOT NULL CHECK (version > 0),
    policy_sha256 text NOT NULL CHECK (policy_sha256 ~ '^[0-9a-f]{64}$'),
    -- The exact signed bytes, so never jsonb.
    payload       bytea NOT NULL,
    signature     bytea NOT NULL CHECK (octet_length(signature) = 64),
    kid           text NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, version)
);

-- shortcut: published rows are never deleted, revisit when the table's size matters.
CREATE TABLE outbox_events (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    topic        text NOT NULL CHECK (topic IN ('policy', 'killswitch')),
    payload      bytea NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    published_at timestamptz
);
CREATE INDEX outbox_events_unpublished ON outbox_events (id) WHERE published_at IS NULL;

CREATE TABLE hitl_tickets (
    tenant_id      uuid NOT NULL,
    id             uuid NOT NULL,
    agent_id       uuid NOT NULL,
    connector      text NOT NULL,
    tool_name      text NOT NULL,
    args_sha256    text NOT NULL CHECK (args_sha256 ~ '^[0-9a-f]{64}$'),
    redacted_args  jsonb,
    reservation_id uuid NOT NULL,
    status         text NOT NULL DEFAULT 'PENDING'
                   CHECK (status IN ('PENDING', 'APPROVED', 'DENIED', 'CONSUMED', 'EXPIRED')),
    decided_by     uuid,
    decided_at     timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, agent_id) REFERENCES agents (tenant_id, id),
    FOREIGN KEY (tenant_id, decided_by) REFERENCES users (tenant_id, id),
    CHECK (status NOT IN ('APPROVED', 'DENIED', 'CONSUMED') OR (decided_by IS NOT NULL AND decided_at IS NOT NULL))
);

-- Kill-switches and revoked tokens. A row is active until lifted_at is set.
CREATE TABLE revocations (
    tenant_id  uuid NOT NULL REFERENCES tenants (id),
    id         uuid NOT NULL,
    scope      text NOT NULL CHECK (scope IN ('tenant', 'agent', 'token')),
    agent_id   uuid,
    token_id   text,
    reason     text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    lifted_at  timestamptz,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, agent_id) REFERENCES agents (tenant_id, id),
    CHECK ((agent_id IS NOT NULL) = (scope IN ('agent', 'token'))),
    CHECK ((token_id IS NOT NULL) = (scope = 'token')),
    CHECK (scope <> 'token' OR lifted_at IS NULL)
);

-- The last row of each tenant's audit chain, locked while a row is added.
CREATE TABLE audit_heads (
    tenant_id uuid PRIMARY KEY REFERENCES tenants (id),
    seq       bigint NOT NULL DEFAULT 0,
    row_hash  bytea NOT NULL DEFAULT decode(repeat('00', 32), 'hex') CHECK (octet_length(row_hash) = 32)
);

-- The primary key makes a redelivered event a duplicate instead of a second row. It
-- must include the partition key, and an event always carries the same occurred_at.
CREATE TABLE audit_logs (
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    event_id    uuid NOT NULL,
    occurred_at timestamptz NOT NULL,
    seq         bigint NOT NULL CHECK (seq > 0),
    prev_hash   bytea NOT NULL CHECK (octet_length(prev_hash) = 32),
    row_hash    bytea NOT NULL CHECK (octet_length(row_hash) = 32),
    -- The exact hashed bytes, so never jsonb.
    payload     bytea NOT NULL,
    row_sig     bytea NOT NULL CHECK (octet_length(row_sig) = 64),
    kid         text NOT NULL,
    PRIMARY KEY (tenant_id, event_id, occurred_at)
) PARTITION BY RANGE (occurred_at);
CREATE INDEX audit_logs_seq ON audit_logs (tenant_id, seq);

-- Catches events outside every monthly partition, such as from a clock that is wrong.
CREATE TABLE audit_logs_default PARTITION OF audit_logs DEFAULT;
ALTER TABLE audit_logs_default ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs_default FORCE ROW LEVEL SECURITY;

-- Creates the partitions for this month and the next ones, in UTC. A month that
-- already has rows in the default partition stays there: Postgres would refuse to
-- split it, and that must not stop ZTG from starting.
CREATE FUNCTION create_audit_partitions(p_now timestamptz, p_months integer) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
    first timestamp := date_trunc('month', p_now AT TIME ZONE 'UTC');
    lo    timestamptz;
    hi    timestamptz;
    part  text;
BEGIN
    FOR i IN 0..p_months LOOP
        lo := (first + make_interval(months => i)) AT TIME ZONE 'UTC';
        hi := (first + make_interval(months => i + 1)) AT TIME ZONE 'UTC';
        part := 'audit_logs_' || to_char(first + make_interval(months => i), 'YYYY_MM');
        CONTINUE WHEN to_regclass('public.' || part) IS NOT NULL
            OR EXISTS (SELECT 1 FROM public.audit_logs_default WHERE occurred_at >= lo AND occurred_at < hi);
        EXECUTE format('CREATE TABLE public.%I PARTITION OF public.audit_logs FOR VALUES FROM (%L) TO (%L)', part, lo, hi);
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', part);
        EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', part);
    END LOOP;
END
$$;
REVOKE ALL ON FUNCTION create_audit_partitions FROM PUBLIC;

-- Row-level security. A missing tenant setting reads as NULL, or as '' once the
-- connection has been used before, and both match no row.
DO $$
DECLARE
    t   text;
    col text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'tenants', 'users', 'connectors', 'policy_packs', 'agents', 'agent_pack_attachments',
        'tenant_policy_state', 'policy_versions', 'outbox_events', 'hitl_tickets', 'revocations',
        'audit_heads', 'audit_logs'
    ] LOOP
        col := CASE t WHEN 'tenants' THEN 'id' ELSE 'tenant_id' END;
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I TO ztg_app
                USING (%2$I = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid)
                WITH CHECK (%2$I = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid)', t, col);
    END LOOP;
END
$$;

GRANT SELECT, INSERT, UPDATE (name, status) ON tenants TO ztg_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON users, connectors, policy_packs, agents, agent_pack_attachments TO ztg_app;
GRANT SELECT, INSERT, UPDATE ON tenant_policy_state, hitl_tickets, audit_heads TO ztg_app;
GRANT SELECT, INSERT, UPDATE (lifted_at) ON revocations TO ztg_app;
-- History is append-only.
GRANT SELECT, INSERT ON policy_versions, audit_logs TO ztg_app;
GRANT INSERT ON outbox_events TO ztg_app;

-- Exception 1 of 2 to tenant isolation: the relay reads every tenant's outbox.
GRANT SELECT, UPDATE (published_at) ON outbox_events TO ztg_outbox_relay;
CREATE POLICY relay_reads ON outbox_events FOR SELECT TO ztg_outbox_relay USING (true);
CREATE POLICY relay_marks ON outbox_events FOR UPDATE TO ztg_outbox_relay USING (true) WITH CHECK (true);

-- Exception 2 of 2: finding a tenant by slug before anyone has signed in.
GRANT SELECT (id, slug, status) ON tenants TO ztg_tenant_lookup;
CREATE POLICY lookup_reads ON tenants FOR SELECT TO ztg_tenant_lookup USING (true);
CREATE FUNCTION lookup_tenant(p_slug text) RETURNS TABLE (tenant_id uuid, slug text, status text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
    SELECT t.id, t.slug, t.status FROM public.tenants t WHERE t.slug = p_slug
$$;
ALTER FUNCTION lookup_tenant OWNER TO ztg_tenant_lookup;
REVOKE ALL ON FUNCTION lookup_tenant FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lookup_tenant TO ztg_app;
