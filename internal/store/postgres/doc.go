// Package postgres is the management plane's store: tenant-scoped transactions under
// row-level security, migrations, the outbox and the audit log. The runtime plane
// must never import it.
package postgres
