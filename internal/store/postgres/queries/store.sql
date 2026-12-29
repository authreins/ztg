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

-- Only for a call that was never sent, so its approval, if any, was not used either.
-- name: ReleaseReservation :exec
WITH released AS (
    UPDATE quota_reservations r SET state = 'RELEASED', updated_at = now()
    WHERE r.tenant_id = sqlc.arg(tenant_id) AND r.id = sqlc.arg(id) AND r.state = 'RESERVED'
)
UPDATE hitl_tickets t SET status = 'EXPIRED'
WHERE t.tenant_id = sqlc.arg(tenant_id) AND t.reservation_id = sqlc.arg(id) AND t.status IN ('PENDING', 'APPROVED');

-- A ticket for an agent that was deleted in the meantime is not needed anymore.
-- name: InsertTicket :exec
INSERT INTO hitl_tickets (tenant_id, id, agent_id, connector, tool_name, args_sha256, redacted_args, reservation_id, expires_at)
SELECT a.tenant_id, sqlc.arg(id), a.id, sqlc.arg(connector), sqlc.arg(tool_name), sqlc.arg(args_sha256), sqlc.arg(redacted_args), sqlc.arg(reservation_id), sqlc.arg(expires_at)
FROM agents a WHERE a.tenant_id = sqlc.arg(tenant_id) AND a.id = sqlc.arg(agent_id)
ON CONFLICT DO NOTHING;

-- The runtime can report that a ticket is over, but only a person can approve or deny it.
-- name: CloseTicket :exec
UPDATE hitl_tickets SET status = sqlc.arg(status)
WHERE tenant_id = $1 AND id = $2 AND (status = 'APPROVED' OR status = 'PENDING' AND sqlc.arg(status) = 'EXPIRED');

-- name: DecideTicket :one
UPDATE hitl_tickets SET status = sqlc.arg(status), decided_by = sqlc.arg(decided_by), decided_at = now()
WHERE tenant_id = $1 AND id = $2 AND status = 'PENDING' AND expires_at > now()
RETURNING agent_id, connector, tool_name, args_sha256, reservation_id, expires_at;

-- name: InsertRevocation :execrows
INSERT INTO revocations (tenant_id, id, scope, agent_id, token_id, reason)
SELECT sqlc.arg(tenant_id), uuidv7(), sqlc.arg(scope), sqlc.narg(agent_id), sqlc.narg(token_id), sqlc.arg(reason)
WHERE NOT EXISTS (
    SELECT 1 FROM revocations r WHERE r.tenant_id = sqlc.arg(tenant_id) AND r.scope = sqlc.arg(scope) AND r.lifted_at IS NULL
    AND r.agent_id IS NOT DISTINCT FROM sqlc.narg(agent_id) AND r.token_id IS NOT DISTINCT FROM sqlc.narg(token_id));

-- name: LiftRevocation :execrows
UPDATE revocations SET lifted_at = now()
WHERE tenant_id = sqlc.arg(tenant_id) AND scope = sqlc.arg(scope) AND agent_id IS NOT DISTINCT FROM sqlc.narg(agent_id) AND lifted_at IS NULL;

-- name: LockUnpublishedEvents :many
SELECT id, tenant_id, topic, payload FROM outbox_events
WHERE published_at IS NULL AND id > sqlc.arg(after_id) ORDER BY id LIMIT sqlc.arg(max_rows) FOR UPDATE SKIP LOCKED;

-- name: MarkPublished :exec
UPDATE outbox_events SET published_at = now() WHERE id = ANY(sqlc.arg(ids)::bigint[]);
