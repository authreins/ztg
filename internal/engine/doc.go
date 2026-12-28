// Package engine evaluates each tool call in order: kill-switch, explicit deny,
// require-approval or allow (neither is a default deny), quota, then approval. Pure
// domain package: no net/http, pgx or go-redis.
package engine
