-- Connector Profiles that a tenant has written itself. The built-in ones are in the binary.
-- connectors.profile names one of either kind.
CREATE TABLE connector_profiles (
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    name        text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    source_yaml text NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, name)
);
ALTER TABLE connector_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE connector_profiles FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON connector_profiles TO ztg_app
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON connector_profiles TO ztg_app;
