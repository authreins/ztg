# web

The Next.js console. It talks only to `ztg-control`, never to `ztg-runtime`.

- `proxy.ts` forwards `/api/v1/*` to `ZTG_CONTROL_URL` and sets the content security policy. It does not check who is signed in.
- Every page of the console calls `requireUser()` from `lib/session.ts`, which asks `ztg-control`. Hiding a button from a role is only a courtesy: `ztg-control` checks the role again.
- Pages read on the server with `load()`. The browser changes things with `useSend()` from `lib/use-send.ts`, which then loads the page again, so nothing looks done before `ztg-control` says so.
- The logo is `Mark` in `components/logo.tsx`: a shield whose top edge is a fort's battlements, drawn on whole pixels of 16. `app/icon.svg` is the same for browser tabs, with square corners that stay sharp at 16 px, and turns lighter in dark mode.
- The look: a white ground with a breath of colour (`.glow` in `app/globals.css`), white cards with hairlines, one accent colour, and a dark title bar only on what a machine says (`Window` in `components/ui.tsx`). No large areas of strong colour. Colour never says something alone: an outcome always has a word next to it. The production CSP allows no `style` attributes.
- `components/nav.tsx` asks every few seconds whether a call waits for a person. `app/(console)/live` follows the audit log over server-sent events.
- `lib/types.ts` describes the answers of the API by hand. Change it together with `pkg/app/control`.
- Light by default. The colours are in `app/globals.css`, under the names that shadcn/ui uses.

See [CONTRIBUTING.md](../../CONTRIBUTING.md) to run it.
