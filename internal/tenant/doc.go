// Package tenant propagates the tenant identity through context and fails closed
// when it is missing. Pure domain package: no net/http, pgx or go-redis.
package tenant
