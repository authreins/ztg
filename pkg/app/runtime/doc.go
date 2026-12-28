// Package runtime is the composition root of the runtime plane: it wires internal
// packages and ext hooks into a runnable ztg-runtime app.
//
// It must never import internal/store/postgres or pgx, directly or transitively.
package runtime
