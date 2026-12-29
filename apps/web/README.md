# web

The Next.js console. It talks only to `ztg-control`, never to `ztg-runtime`.

- `proxy.ts` forwards `/api/v1/*` to `ZTG_CONTROL_URL` and sets the content security policy. It does not check who is signed in.
- Every page calls `sessionUser()` from `lib/session.ts`, which asks `ztg-control`.
- Light by default. The colours are in `app/globals.css`, under the names that shadcn/ui uses.

See [CONTRIBUTING.md](../../CONTRIBUTING.md) to run it.
