// Package audit redacts secrets and PII, and builds and verifies the per-tenant
// SHA-256 hash chain. Pure domain package: no net/http, pgx or go-redis.
package audit
