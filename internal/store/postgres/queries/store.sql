-- Every tenant query names its tenant, although row-level security already limits it.
-- The three relay queries at the end run as ztg_outbox_relay, across all tenants.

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
INSERT INTO policy_versions (tenant_id, version, policy_sha256, payload, signature, kid, created_by, restores)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8);

-- name: SetActiveVersion :exec
UPDATE tenant_policy_state SET active_version = $2 WHERE tenant_id = $1;

-- name: InsertOutboxEvent :one
INSERT INTO outbox_events (tenant_id, topic, payload) VALUES ($1, $2, $3) RETURNING id;

-- name: LockAuditHead :one
SELECT seq, row_hash FROM audit_heads WHERE tenant_id = $1 FOR UPDATE;

-- name: InsertAuditLog :execrows
INSERT INTO audit_logs (tenant_id, event_id, occurred_at, seq, prev_hash, row_hash, payload, row_sig, kid)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT DO NOTHING;

-- One statement, so that rows added meanwhile cannot make the two numbers differ.
-- name: GetAuditHead :one
SELECT h.seq, h.row_hash, (SELECT count(*) FROM audit_logs l WHERE l.tenant_id = h.tenant_id) AS logged
FROM audit_heads h WHERE h.tenant_id = $1;

-- name: GetAuditPayload :one
SELECT payload FROM audit_logs WHERE tenant_id = $1 AND event_id = $2;

-- name: SetAuditHead :exec
UPDATE audit_heads SET seq = $2, row_hash = $3 WHERE tenant_id = $1;

-- name: ListAuditLogs :many
SELECT seq, prev_hash, row_hash, payload, row_sig FROM audit_logs
WHERE tenant_id = $1 AND seq > sqlc.arg(after_seq) ORDER BY seq LIMIT sqlc.arg(max_rows);

-- Events can arrive twice or out of order. A commit is proof that the call happened, so it
-- always wins. Nothing else changes a reservation that has left RESERVED: only
-- ReconcileReservation releases one in doubt.
-- name: UpsertReservation :exec
INSERT INTO quota_reservations AS r (tenant_id, id, audit_id, agent_id, connector, tool_name, args_sha256, is_write, amount_cents, currency, quotas, state, sent_at, event_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
ON CONFLICT (tenant_id, id) DO UPDATE SET
    state = CASE WHEN r.state = 'RESERVED' OR EXCLUDED.state = 'COMMITTED' THEN EXCLUDED.state ELSE r.state END,
    sent_at = GREATEST(r.sent_at, EXCLUDED.sent_at),
    quotas = r.quotas || EXCLUDED.quotas,
    updated_at = now();

-- name: ReconcileReservation :one
UPDATE quota_reservations SET state = sqlc.arg(state), updated_at = now()
WHERE tenant_id = $1 AND id = $2 AND state = 'IN_DOUBT' RETURNING event_id, sent_at;

-- Takes over what became of a call from Redis, unless an audit event has told already. The
-- time of sending is a guess if the event about it got lost.
-- name: SettleReservation :exec
WITH settled AS (
    UPDATE quota_reservations r SET state = sqlc.arg(state)::text, updated_at = now(),
        sent_at = CASE WHEN sqlc.arg(state)::text = 'RELEASED' THEN r.sent_at ELSE COALESCE(r.sent_at, now()) END
    WHERE r.tenant_id = sqlc.arg(tenant_id) AND r.id = sqlc.arg(id) AND r.state = 'RESERVED'
)
UPDATE hitl_tickets t SET status = CASE WHEN sqlc.arg(state)::text = 'RELEASED' THEN 'EXPIRED' ELSE 'CONSUMED' END
WHERE t.tenant_id = sqlc.arg(tenant_id) AND t.reservation_id = sqlc.arg(id)
AND (t.status = 'APPROVED' OR t.status = 'PENDING' AND sqlc.arg(state)::text = 'RELEASED');

-- name: ListOpenReservations :many
SELECT id, created_at, (sent_at IS NOT NULL)::boolean AS sent FROM quota_reservations
WHERE tenant_id = sqlc.arg(tenant_id) AND state = 'RESERVED' AND updated_at <= sqlc.arg(before) ORDER BY updated_at;

-- The calls that still count against a quota, and those in doubt, which block an identical
-- call for at least a day.
-- name: ListPastCalls :many
SELECT id, audit_id, agent_id, connector, tool_name, args_sha256, is_write, amount_cents, quotas, state, sent_at FROM quota_reservations r
WHERE tenant_id = sqlc.arg(tenant_id) AND state IN ('COMMITTED', 'IN_DOUBT')
AND sent_at > now() - make_interval(secs => GREATEST(
    CASE WHEN state = 'IN_DOUBT' THEN 86400 ELSE 0 END, (SELECT max(q.value::bigint) FROM jsonb_each_text(r.quotas) q)))
ORDER BY sent_at;

-- name: ListRecentCallers :many
SELECT DISTINCT (convert_from(payload, 'UTF8')::jsonb ->> 'agent_id')::text AS agent_id, COALESCE(convert_from(payload, 'UTF8')::jsonb ->> 'human_sub', '')::text AS human_sub
FROM audit_logs WHERE tenant_id = sqlc.arg(tenant_id) AND occurred_at > sqlc.arg(since);

-- name: GetActivePolicy :one
SELECT v.payload, v.signature FROM tenant_policy_state s
JOIN policy_versions v ON v.tenant_id = s.tenant_id AND v.version = s.active_version WHERE s.tenant_id = $1;

-- A ticket for an agent that was deleted in the meantime is not needed anymore.
-- name: InsertTicket :exec
INSERT INTO hitl_tickets (tenant_id, id, agent_id, connector, tool_name, args_sha256, redacted_args, reservation_id, expires_at, event_id)
SELECT a.tenant_id, sqlc.arg(id), a.id, sqlc.arg(connector), sqlc.arg(tool_name), sqlc.arg(args_sha256), sqlc.arg(redacted_args), sqlc.arg(reservation_id), sqlc.arg(expires_at), sqlc.arg(event_id)
FROM agents a WHERE a.tenant_id = sqlc.arg(tenant_id) AND a.id = sqlc.arg(agent_id)
ON CONFLICT DO NOTHING;

-- The runtime can report that a ticket is over, but only a person can approve or deny it.
-- name: CloseTicket :exec
UPDATE hitl_tickets SET status = sqlc.arg(status)
WHERE tenant_id = $1 AND id = $2 AND (status = 'APPROVED' OR status = 'PENDING' AND sqlc.arg(status) = 'EXPIRED');

-- name: DecideTicket :one
UPDATE hitl_tickets SET status = sqlc.arg(status), decided_by = sqlc.arg(decided_by), decided_at = now()
WHERE tenant_id = $1 AND id = $2 AND status = 'PENDING' AND expires_at > now()
RETURNING agent_id, connector, tool_name, args_sha256, reservation_id, expires_at, event_id;

-- name: IsRevoked :one
SELECT EXISTS (SELECT 1 FROM revocations WHERE tenant_id = sqlc.arg(tenant_id) AND scope = sqlc.arg(scope) AND lifted_at IS NULL
    AND agent_id IS NOT DISTINCT FROM sqlc.narg(agent_id) AND token_id IS NOT DISTINCT FROM sqlc.narg(token_id));

-- name: InsertRevocation :exec
INSERT INTO revocations (tenant_id, id, scope, agent_id, token_id, reason, version, created_by)
VALUES (sqlc.arg(tenant_id), uuidv7(), sqlc.arg(scope), sqlc.narg(agent_id), sqlc.narg(token_id), sqlc.arg(reason), sqlc.arg(version), sqlc.narg(created_by));

-- name: LiftRevocation :exec
UPDATE revocations SET lifted_at = now(), version = sqlc.arg(version), lifted_by = sqlc.narg(lifted_by)
WHERE tenant_id = sqlc.arg(tenant_id) AND scope = sqlc.arg(scope) AND agent_id IS NOT DISTINCT FROM sqlc.narg(agent_id) AND lifted_at IS NULL;

-- The last change of every switch, oldest first. A token lives for at most 90 days, so older
-- revocations of tokens do not matter anymore.
-- name: ListSwitches :many
SELECT scope, agent_id, token_id, version, is_on FROM (
    SELECT DISTINCT ON (scope, agent_id, token_id) scope, agent_id, token_id, version, (lifted_at IS NULL)::boolean AS is_on FROM revocations
    WHERE tenant_id = $1 AND (scope <> 'token' OR created_at > now() - interval '91 days')
    ORDER BY scope, agent_id, token_id, version DESC
) last ORDER BY version;

-- name: LockUnpublishedEvents :many
SELECT id, tenant_id, topic, payload FROM outbox_events
WHERE published_at IS NULL AND id > sqlc.arg(after_id) ORDER BY id LIMIT sqlc.arg(max_rows) FOR UPDATE SKIP LOCKED;

-- name: MarkPublished :exec
UPDATE outbox_events SET published_at = now() WHERE id = ANY(sqlc.arg(ids)::bigint[]);

-- Hops from one tenant to the next in the index, instead of reading every event.
--
-- shortcut: a tenant without any event has nothing to restore, so it is left out. Revisit
-- when published events get deleted.
-- name: ListTenants :many
WITH RECURSIVE t AS (
    (SELECT o.tenant_id FROM outbox_events o ORDER BY o.tenant_id LIMIT 1)
    UNION ALL
    SELECT (SELECT o.tenant_id FROM outbox_events o WHERE o.tenant_id > t.tenant_id ORDER BY o.tenant_id LIMIT 1) FROM t WHERE t.tenant_id IS NOT NULL
)
SELECT t.tenant_id FROM t WHERE t.tenant_id IS NOT NULL;
