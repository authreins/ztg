// Package proxy serves the MCP and OpenAPI proxy routes, enforces ztg.lock.json and
// dials upstreams through an SSRF-safe dialer.
//
// It must never import internal/store/postgres or pgx, directly or transitively.
package proxy
