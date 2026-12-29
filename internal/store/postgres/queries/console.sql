-- What the console reads and changes. Agents, packs and guardrails are drafts: they take
-- effect only once a policy is published.

-- An empty slug means all of them.
-- name: ListAgents :many
SELECT a.id, a.slug, a.name, a.caller_mode, a.mode, a.max_token_ttl, a.overrides_yaml, a.created_at, a.updated_at,
    (SELECT COALESCE(array_agg(p.name ORDER BY p.name), '{}') FROM agent_pack_attachments x
        JOIN policy_packs p ON p.tenant_id = x.tenant_id AND p.id = x.pack_id
        WHERE x.tenant_id = a.tenant_id AND x.agent_id = a.id)::text[] AS packs,
    EXISTS (SELECT 1 FROM revocations r WHERE r.tenant_id = a.tenant_id AND r.scope = 'agent' AND r.agent_id = a.id AND r.lifted_at IS NULL) AS stopped
FROM agents a WHERE a.tenant_id = sqlc.arg(tenant_id) AND (a.slug = sqlc.arg(slug)::text OR sqlc.arg(slug)::text = '') ORDER BY a.slug;

-- name: InsertAgent :exec
INSERT INTO agents (tenant_id, id, slug, name, caller_mode, mode, max_token_ttl, overrides_yaml)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8);

-- name: UpdateAgent :one
UPDATE agents SET name = sqlc.arg(name), caller_mode = sqlc.arg(caller_mode), mode = sqlc.arg(mode), max_token_ttl = sqlc.arg(max_token_ttl),
    overrides_yaml = sqlc.narg(overrides_yaml), updated_at = now()
WHERE tenant_id = sqlc.arg(tenant_id) AND slug = sqlc.arg(slug) RETURNING id;

-- name: DetachPacks :exec
DELETE FROM agent_pack_attachments WHERE tenant_id = $1 AND agent_id = $2;

-- name: AttachPacks :execrows
INSERT INTO agent_pack_attachments (tenant_id, agent_id, pack_id)
SELECT p.tenant_id, sqlc.arg(agent_id), p.id FROM policy_packs p WHERE p.tenant_id = sqlc.arg(tenant_id) AND p.name = ANY(sqlc.arg(names)::text[]);

-- An empty name means all of them.
-- name: ListPacks :many
SELECT p.name, p.source_yaml, p.template, p.template_sha256, p.updated_at,
    (SELECT COALESCE(array_agg(a.slug ORDER BY a.slug), '{}') FROM agent_pack_attachments x
        JOIN agents a ON a.tenant_id = x.tenant_id AND a.id = x.agent_id
        WHERE x.tenant_id = p.tenant_id AND x.pack_id = p.id)::text[] AS agents
FROM policy_packs p WHERE p.tenant_id = sqlc.arg(tenant_id) AND (p.name = sqlc.arg(name)::text OR sqlc.arg(name)::text = '') ORDER BY p.name;

-- name: InsertPack :exec
INSERT INTO policy_packs (tenant_id, id, name, source_yaml) VALUES ($1, $2, $3, $4);

-- A copy that is now the same as a version of its template follows that version.
-- name: UpdatePack :execrows
UPDATE policy_packs SET source_yaml = sqlc.arg(source_yaml), updated_at = now(),
    template_sha256 = CASE WHEN template IS NOT NULL THEN COALESCE(sqlc.narg(template_sha256), template_sha256) END
WHERE tenant_id = sqlc.arg(tenant_id) AND name = sqlc.arg(name);

-- name: DeletePack :execrows
DELETE FROM policy_packs WHERE tenant_id = $1 AND name = $2;

-- name: GetTenantSlug :one
SELECT slug FROM tenants WHERE id = $1;

-- name: GetGuardrails :one
SELECT guardrails_yaml FROM tenant_policy_state WHERE tenant_id = $1;

-- name: SetGuardrails :exec
UPDATE tenant_policy_state SET guardrails_yaml = sqlc.narg(guardrails_yaml) WHERE tenant_id = sqlc.arg(tenant_id);

-- shortcut: only the newest versions are listed, revisit when someone needs older ones.
-- The newest version is always the active one.
-- name: ListPolicyVersions :many
SELECT v.version, v.policy_sha256, v.created_at, v.restores, COALESCE(u.email, '')::text AS created_by
FROM policy_versions v LEFT JOIN users u ON u.tenant_id = v.tenant_id AND u.id = v.created_by
WHERE v.tenant_id = $1 ORDER BY v.version DESC LIMIT 100;

-- name: GetPolicyVersion :one
SELECT payload, signature FROM policy_versions WHERE tenant_id = $1 AND version = $2;

-- name: InsertAgentToken :exec
INSERT INTO agent_tokens (tenant_id, id, agent_id, name, trigger, human_sub, human_groups, created_by, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);

-- name: ListAgentTokens :many
SELECT t.id, t.name, t.trigger, t.human_sub, t.human_groups, COALESCE(u.email, '')::text AS created_by, t.created_at, t.expires_at,
    EXISTS (SELECT 1 FROM revocations r WHERE r.tenant_id = t.tenant_id AND r.scope = 'token' AND r.token_id = t.id::text) AS revoked
FROM agent_tokens t LEFT JOIN users u ON u.tenant_id = t.tenant_id AND u.id = t.created_by
WHERE t.tenant_id = sqlc.arg(tenant_id) AND t.agent_id = sqlc.arg(agent_id) AND t.expires_at > now() ORDER BY t.created_at DESC, t.id;

-- name: HasAgentToken :one
SELECT EXISTS (SELECT 1 FROM agent_tokens WHERE tenant_id = $1 AND agent_id = $2 AND id = $3);

-- Everything that is off now. A token lives for at most 90 days, so older ones do not matter.
-- name: ListActiveSwitches :many
SELECT r.scope, r.agent_id, r.token_id, COALESCE(a.slug, '')::text AS agent, r.reason, r.created_at, COALESCE(u.email, '')::text AS created_by, r.version
FROM revocations r LEFT JOIN agents a ON a.tenant_id = r.tenant_id AND a.id = r.agent_id
LEFT JOIN users u ON u.tenant_id = r.tenant_id AND u.id = r.created_by
WHERE r.tenant_id = $1 AND r.lifted_at IS NULL AND (r.scope <> 'token' OR r.created_at > now() - interval '91 days') ORDER BY r.version DESC;

-- A ticket that nobody answered in time is over, even if no runtime has said so yet.
--
-- shortcut: at most 100 rows, revisit when more requests than that wait at once.
-- name: ListTickets :many
SELECT t.id, CASE WHEN t.status = 'PENDING' AND t.expires_at <= now() THEN 'EXPIRED' ELSE t.status END::text AS status,
    COALESCE(a.slug, '')::text AS agent, t.created_at, t.expires_at, COALESCE(u.email, '')::text AS decided_by, t.decided_at, l.payload
FROM hitl_tickets t JOIN audit_logs l ON l.tenant_id = t.tenant_id AND l.event_id = t.event_id
LEFT JOIN agents a ON a.tenant_id = t.tenant_id AND a.id = t.agent_id
LEFT JOIN users u ON u.tenant_id = t.tenant_id AND u.id = t.decided_by
WHERE t.tenant_id = sqlc.arg(tenant_id) AND (t.id = sqlc.narg(id)::uuid
    OR sqlc.narg(id)::uuid IS NULL AND (t.status = 'PENDING' AND t.expires_at > now()) = sqlc.arg(pending)::boolean)
ORDER BY CASE WHEN sqlc.arg(pending)::boolean THEN t.expires_at END, t.created_at DESC LIMIT 100;

-- shortcut: only the newest 100, revisit when more calls than that are in doubt.
-- name: ListInDoubt :many
SELECT r.id, COALESCE(a.slug, '')::text AS agent, r.sent_at, l.payload
FROM quota_reservations r JOIN audit_logs l ON l.tenant_id = r.tenant_id AND l.event_id = r.event_id
LEFT JOIN agents a ON a.tenant_id = r.tenant_id AND a.id = r.agent_id
WHERE r.tenant_id = $1 AND r.state = 'IN_DOUBT' ORDER BY r.updated_at DESC LIMIT 100;

-- shortcut: the filters read rows until enough match, revisit when a long log makes a rare
-- agent slow to find.
-- name: ListAuditEvents :many
SELECT l.seq, l.row_hash, l.payload, COALESCE(a.slug, '')::text AS agent, COALESCE(u.email, '')::text AS decided_by
FROM audit_logs l
CROSS JOIN LATERAL (SELECT convert_from(l.payload, 'UTF8')::jsonb AS doc) e
LEFT JOIN agents a ON a.tenant_id = l.tenant_id AND a.id = (e.doc ->> 'agent_id')::uuid
LEFT JOIN users u ON u.tenant_id = l.tenant_id AND u.id = (e.doc ->> 'decided_by')::uuid
WHERE l.tenant_id = sqlc.arg(tenant_id) AND (sqlc.arg(before)::bigint = 0 OR l.seq < sqlc.arg(before)::bigint)
AND l.seq > sqlc.arg(after)::bigint
AND (sqlc.arg(agent)::text = '' OR a.slug = sqlc.arg(agent)::text) AND (sqlc.arg(decision)::text = '' OR e.doc ->> 'decision' = sqlc.arg(decision)::text)
ORDER BY l.seq DESC LIMIT sqlc.arg(max_rows);

-- An empty slug means all of them. The external ID is the tenant's own, for its vaults.
-- name: ListConnectors :many
SELECT c.slug, c.kind, c.base_url, c.profile, c.secret_provider, c.secret_ref, c.secret_settings, c.lockfile_json, c.created_at, c.updated_at
FROM connectors c WHERE c.tenant_id = sqlc.arg(tenant_id) AND (c.slug = sqlc.arg(slug)::text OR sqlc.arg(slug)::text = '') ORDER BY c.slug;

-- name: GetExternalID :one
SELECT aws_external_id::text FROM tenants WHERE id = $1;

-- name: InsertConnector :exec
INSERT INTO connectors (tenant_id, id, slug, kind, base_url, profile, secret_provider, secret_ref, secret_settings)
VALUES ($1, gen_random_uuid(), $2, $3, $4, $5, $6, $7, $8);

-- Another address can be another server, so its tools need new approvals.
-- name: UpdateConnector :execrows
UPDATE connectors SET lockfile_json = CASE WHEN base_url = sqlc.arg(base_url) THEN lockfile_json ELSE '{}' END,
    base_url = sqlc.arg(base_url), profile = sqlc.narg(profile), secret_provider = sqlc.arg(secret_provider),
    secret_ref = sqlc.narg(secret_ref), secret_settings = sqlc.arg(secret_settings), updated_at = now()
WHERE tenant_id = sqlc.arg(tenant_id) AND slug = sqlc.arg(slug);

-- name: DeleteConnector :execrows
DELETE FROM connectors WHERE tenant_id = $1 AND slug = $2;

-- name: LockConnector :one
SELECT base_url, lockfile_json FROM connectors WHERE tenant_id = $1 AND slug = $2 FOR UPDATE;

-- name: SetLockfile :exec
UPDATE connectors SET lockfile_json = $3, updated_at = now() WHERE tenant_id = $1 AND slug = $2;

-- An empty name means all of them.
-- name: ListProfiles :many
SELECT p.name, p.source_yaml, p.updated_at FROM connector_profiles p
WHERE p.tenant_id = sqlc.arg(tenant_id) AND (p.name = sqlc.arg(name)::text OR sqlc.arg(name)::text = '') ORDER BY p.name;

-- name: SaveProfile :exec
INSERT INTO connector_profiles (tenant_id, name, source_yaml) VALUES ($1, $2, $3)
ON CONFLICT (tenant_id, name) DO UPDATE SET source_yaml = EXCLUDED.source_yaml, updated_at = now();

-- name: ProfileInUse :one
SELECT EXISTS (SELECT 1 FROM connectors WHERE tenant_id = sqlc.arg(tenant_id) AND profile = sqlc.arg(name)::text);

-- name: DeleteProfile :execrows
DELETE FROM connector_profiles WHERE tenant_id = $1 AND name = $2;
