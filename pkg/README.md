# pkg

The only packages other modules can import. Keep them small: everything here is a public API.

- `contracts`: wire types and typed IDs, standard library only
- `ext`: extension interfaces and their fail-closed defaults
- `app/control`, `app/runtime`: builders for the two servers, kept separate so the runtime never links Postgres
