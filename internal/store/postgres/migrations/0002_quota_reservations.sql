-- A durable copy of the reservations in Redis, so that spend and calls in doubt survive
-- the loss of Redis. ztg-control writes it from the audit stream.
--
-- shortcut: it lags behind Redis by as much as the audit stream does, revisit if a Redis
-- loss may not forget the last calls.
CREATE TABLE quota_reservations (
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    id           uuid NOT NULL,
    -- The event that reserved it. No foreign key, because events can arrive in any order.
    audit_id     uuid NOT NULL,
    agent_id     uuid NOT NULL,
    connector    text NOT NULL,
    tool_name    text NOT NULL,
    args_sha256  text NOT NULL CHECK (args_sha256 ~ '^[0-9a-f]{64}$'),
    is_write     boolean NOT NULL,
    amount_cents bigint CHECK (amount_cents >= 0),
    currency     text NOT NULL DEFAULT '',
    -- The window in seconds of each quota it counts against, by "agent:<rule>" or "org:<rule>".
    quotas       jsonb NOT NULL CHECK (jsonb_typeof(quotas) = 'object'),
    state        text NOT NULL CHECK (state IN ('RESERVED', 'COMMITTED', 'RELEASED', 'IN_DOUBT')),
    -- When it was last sent, which is when its budget starts to count.
    sent_at      timestamptz CHECK (sent_at IS NOT NULL OR state IN ('RESERVED', 'RELEASED')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

ALTER TABLE quota_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE quota_reservations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON quota_reservations TO ztg_app
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE ON quota_reservations TO ztg_app;

-- A reconciliation reaches Redis through the outbox, like every other change.
ALTER TABLE outbox_events DROP CONSTRAINT outbox_events_topic_check;
ALTER TABLE outbox_events ADD CONSTRAINT outbox_events_topic_check CHECK (topic IN ('policy', 'killswitch', 'reservation'));
