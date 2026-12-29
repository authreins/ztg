-- What the REST API needs: who changed what, and a record of every agent token.

ALTER TABLE policy_versions
    -- NULL for a change that nobody signed in to make.
    ADD COLUMN created_by uuid,
    -- The older version that a rollback brought back.
    ADD COLUMN restores bigint CHECK (restores < version),
    ADD FOREIGN KEY (tenant_id, created_by) REFERENCES users (tenant_id, id),
    ADD FOREIGN KEY (tenant_id, restores) REFERENCES policy_versions (tenant_id, version);

ALTER TABLE revocations
    ADD COLUMN created_by uuid,
    ADD COLUMN lifted_by uuid,
    ADD FOREIGN KEY (tenant_id, created_by) REFERENCES users (tenant_id, id),
    ADD FOREIGN KEY (tenant_id, lifted_by) REFERENCES users (tenant_id, id);
GRANT UPDATE (lifted_by) ON revocations TO ztg_app;

-- What is known about each delegation token, never the token itself. Without its ID nobody
-- could revoke a single one.
CREATE TABLE agent_tokens (
    tenant_id    uuid NOT NULL,
    id           uuid NOT NULL,
    agent_id     uuid NOT NULL,
    name         text NOT NULL DEFAULT '',
    trigger      text NOT NULL CHECK (trigger IN ('interactive', 'cron', 'webhook')),
    -- The person behind a shared bot, if the token is for one.
    human_sub    text,
    human_groups text[] NOT NULL DEFAULT '{}',
    created_by   uuid,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, agent_id) REFERENCES agents (tenant_id, id),
    FOREIGN KEY (tenant_id, created_by) REFERENCES users (tenant_id, id)
);
CREATE INDEX agent_tokens_agent ON agent_tokens (tenant_id, agent_id, expires_at);

ALTER TABLE agent_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON agent_tokens TO ztg_app
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
GRANT SELECT, INSERT ON agent_tokens TO ztg_app;
