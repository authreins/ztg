-- What ztg-control needs to restore Redis after it lost its data.

-- The outbox ID of the last change. Redis and the runtimes order changes by it, so a
-- restored switch must keep it, or a runtime that remembers an older change ignores it.
ALTER TABLE revocations ADD COLUMN version bigint NOT NULL DEFAULT 1 CHECK (version > 0);
ALTER TABLE revocations ALTER COLUMN version DROP DEFAULT;
GRANT UPDATE (version) ON revocations TO ztg_app;
-- Lets an insert return its ID. Row-level security still hides other tenants' rows.
GRANT SELECT (id) ON outbox_events TO ztg_app;

-- The relay finds the tenants that have anything to restore by their events.
CREATE INDEX outbox_events_tenant ON outbox_events (tenant_id);
CREATE INDEX quota_reservations_open ON quota_reservations (tenant_id, updated_at) WHERE state = 'RESERVED';
