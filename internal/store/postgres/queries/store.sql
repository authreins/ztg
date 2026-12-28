-- Every tenant query names its tenant, although row-level security already limits it.
-- The two relay queries at the end run as ztg_outbox_relay, across all tenants.

-- name: InsertTenant :exec
INSERT INTO tenants (id, slug, name) VALUES ($1, $2, $3);

-- name: InsertPolicyState :exec
INSERT INTO tenant_policy_state (tenant_id) VALUES ($1);

-- name: InsertAuditHead :exec
INSERT INTO audit_heads (tenant_id) VALUES ($1);

-- name: InsertTemplateCopy :exec
INSERT INTO policy_packs (tenant_id, id, name, source_yaml, template, template_sha256)
VALUES (sqlc.arg(tenant_id), sqlc.arg(id), sqlc.arg(template)::text, sqlc.arg(source_yaml), sqlc.arg(template)::text, sqlc.arg(template_sha256)::text);

-- name: LockPolicyState :one
SELECT active_version FROM tenant_policy_state WHERE tenant_id = $1 FOR UPDATE;

-- name: InsertPolicyVersion :exec
INSERT INTO policy_versions (tenant_id, version, policy_sha256, payload, signature, kid)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: SetActiveVersion :exec
UPDATE tenant_policy_state SET active_version = $2 WHERE tenant_id = $1;

-- name: InsertOutboxEvent :exec
INSERT INTO outbox_events (tenant_id, topic, payload) VALUES ($1, $2, $3);

-- name: LockAuditHead :one
SELECT seq, row_hash FROM audit_heads WHERE tenant_id = $1 FOR UPDATE;

-- name: InsertAuditLog :execrows
INSERT INTO audit_logs (tenant_id, event_id, occurred_at, seq, prev_hash, row_hash, payload, row_sig, kid)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT DO NOTHING;

-- name: SetAuditHead :exec
UPDATE audit_heads SET seq = $2, row_hash = $3 WHERE tenant_id = $1;

-- name: ListAuditLogs :many
SELECT seq, prev_hash, row_hash, payload, row_sig FROM audit_logs
WHERE tenant_id = $1 AND seq > sqlc.arg(after_seq) ORDER BY seq LIMIT sqlc.arg(max_rows);

-- Events can arrive twice or out of order. A commit is proof that the call happened, so it
-- always wins. Nothing else changes a reservation that has left RESERVED: only
-- ReconcileReservation releases one in doubt.
-- name: UpsertReservation :exec
INSERT INTO quota_reservations AS r (tenant_id, id, audit_id, agent_id, connector, tool_name, args_sha256, is_write, amount_cents, currency, quotas, state, sent_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
ON CONFLICT (tenant_id, id) DO UPDATE SET
    state = CASE WHEN r.state = 'RESERVED' OR EXCLUDED.state = 'COMMITTED' THEN EXCLUDED.state ELSE r.state END,
    sent_at = GREATEST(r.sent_at, EXCLUDED.sent_at),
    quotas = r.quotas || EXCLUDED.quotas,
    updated_at = now();

-- name: ReconcileReservation :execrows
UPDATE quota_reservations SET state = sqlc.arg(state), updated_at = now()
WHERE tenant_id = $1 AND id = $2 AND state = 'IN_DOUBT';

-- name: LockUnpublishedEvents :many
SELECT id, tenant_id, topic, payload FROM outbox_events
WHERE published_at IS NULL ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED;

-- name: MarkPublished :exec
UPDATE outbox_events SET published_at = now() WHERE id = ANY(sqlc.arg(ids)::bigint[]);
