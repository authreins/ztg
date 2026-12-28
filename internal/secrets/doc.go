// Package secrets fetches upstream credentials into memory at call time from AWS
// Secrets Manager, the local environment or the mock sandbox. It never persists or
// logs them.
package secrets
