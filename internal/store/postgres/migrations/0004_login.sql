-- Console sessions of the local login. Only a hash of the token is kept, so reading this
-- table signs nobody in.
CREATE TABLE sessions (
    tenant_id    uuid NOT NULL,
    token_sha256 bytea NOT NULL CHECK (octet_length(token_sha256) = 32),
    user_id      uuid NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, token_sha256),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX sessions_user ON sessions (tenant_id, user_id);

-- Password tries per email since the last success. Emails without a user are counted too,
-- so that a lock does not reveal who has an account.
CREATE TABLE login_attempts (
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    email     text NOT NULL CHECK (email = lower(email)),
    tries     integer NOT NULL,
    ends_at   timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, email)
);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['sessions', 'login_attempts'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I TO ztg_app
                USING (tenant_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid)
                WITH CHECK (tenant_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid)', t);
    END LOOP;
END
$$;

GRANT SELECT, INSERT, DELETE ON sessions TO ztg_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON login_attempts TO ztg_app;
