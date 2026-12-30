-- name: HasUsers :one
SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id = $1);

-- name: InsertUser :exec
INSERT INTO users (tenant_id, id, email, role, password_hash) VALUES ($1, $2, $3, $4, $5);

-- name: GetUser :one
SELECT id, email, role FROM users WHERE tenant_id = $1 AND id = $2;

-- name: GetUserByEmail :one
SELECT id, email, role FROM users WHERE tenant_id = $1 AND email = $2;

-- name: ListUsers :many
SELECT id, email, role FROM users WHERE tenant_id = $1 ORDER BY created_at, id;

-- name: CountAdmins :one
SELECT count(*)::int FROM users WHERE tenant_id = $1 AND role = 'admin';

-- name: UpdateUserRole :execrows
UPDATE users SET role = $3 WHERE tenant_id = $1 AND id = $2;

-- name: GetPassword :one
SELECT id, email, role, password_hash FROM users WHERE tenant_id = $1 AND email = $2;

-- name: SetPassword :execrows
UPDATE users SET password_hash = sqlc.arg(new_hash)
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND password_hash = sqlc.arg(old_hash);

-- name: CountAttempt :one
INSERT INTO login_attempts AS a (tenant_id, email, tries, ends_at)
VALUES (sqlc.arg(tenant_id), sqlc.arg(email), 1, sqlc.arg(ends_at))
ON CONFLICT (tenant_id, email) DO UPDATE SET
    tries = CASE WHEN a.ends_at <= sqlc.arg(now) THEN 1 ELSE a.tries + 1 END,
    ends_at = CASE WHEN a.ends_at <= sqlc.arg(now) THEN excluded.ends_at ELSE a.ends_at END
RETURNING tries, ends_at;

-- SKIP LOCKED, because waiting here while holding the caller's own row could deadlock.
-- name: DeleteOldAttempts :exec
DELETE FROM login_attempts a WHERE a.tenant_id = sqlc.arg(tenant_id) AND a.email IN (
    SELECT b.email FROM login_attempts b WHERE b.tenant_id = sqlc.arg(tenant_id) AND b.ends_at <= sqlc.arg(now) FOR UPDATE SKIP LOCKED);

-- name: DeleteAttempts :exec
DELETE FROM login_attempts WHERE tenant_id = $1 AND email = $2;

-- Only while the password is still the one that was checked. FOR SHARE makes this wait for
-- a password change in progress, which would otherwise miss the new session.
-- name: InsertSession :execrows
INSERT INTO sessions (tenant_id, token_sha256, user_id, expires_at)
SELECT u.tenant_id, sqlc.arg(token_sha256), u.id, sqlc.arg(expires_at) FROM users u
WHERE u.tenant_id = sqlc.arg(tenant_id) AND u.id = sqlc.arg(user_id) AND u.password_hash = sqlc.arg(password_hash) FOR SHARE;

-- name: GetSession :one
SELECT user_id FROM sessions WHERE tenant_id = sqlc.arg(tenant_id) AND token_sha256 = sqlc.arg(token_sha256) AND expires_at > sqlc.arg(now);

-- name: DeleteSession :exec
DELETE FROM sessions WHERE tenant_id = $1 AND token_sha256 = $2;

-- name: DeleteOldSessions :exec
DELETE FROM sessions WHERE tenant_id = sqlc.arg(tenant_id) AND expires_at <= sqlc.arg(now);

-- name: DeleteOtherSessions :exec
DELETE FROM sessions WHERE tenant_id = sqlc.arg(tenant_id) AND user_id = sqlc.arg(user_id) AND token_sha256 <> sqlc.arg(keep);
