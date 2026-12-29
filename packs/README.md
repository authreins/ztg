# packs

The starter Policy Pack and its Connector Profiles, embedded into the binaries.

| Pack | Connector names it expects | What it allows |
| :--- | :--- | :--- |
| `stripe-safe` | `stripe` (hosted MCP), `stripe-api` (REST) | Invoice reads over REST, refunds up to $50, up to $500 with approval, $1,000 a day over both connectors together |

The secret of a connector is one value, here the Stripe API key.

What to know about `stripe-safe`:

- **Refunds only.** Over MCP, Stripe puts every write behind `stripe_api_write`. The pack allows it with `stripe_api_operation_id: PostRefunds` and denies everything else.
- **The amount is required.** Without one, Stripe refunds the whole payment, so ZTG denies the call.
- **Amounts count as USD.** Stripe refunds in the currency of the payment, which the request cannot name. If you also charge in other currencies, the limits are only approximate, until ZTG looks the currency up. Agents should leave `currency` out: ZTG denies any but USD, and Stripe refuses it altogether.
- **Do not ask for approval twice.** Stripe has [approval rules](https://docs.stripe.com/account/approvals) of its own for agent keys, and one for refunds is on by default. If Stripe holds a refund that ZTG has sent, the call stays in doubt and keeps its budget until an operator settles it. Switch Stripe's rule off for the key that ZTG uses, and let ZTG ask.
- **A lost answer over MCP** also leaves the refund in doubt, because Stripe's MCP server takes no idempotency key. Over REST, the agent can repeat the call within 10 minutes.

`profiles/` holds one Connector Profile per vendor API. It names the tools, says which are reads, and maps arguments to attributes such as `call.amount_cents`. A dot leads into an object: `amount: {minor_units: payment.amount}`. See `internal/policy/profile.go` for the fields. Tenants write their own profiles in the same format.

If a vendor's success and error codes do not tell the whole story, a write can say what an answer proves:

- `answer: {done: {object: refund}}`: a successful answer without these values leaves the call in doubt.
- `answer: {held: {error.code: approval_required}}`, for REST: this error does not rule out that the call still happens, so it stays in doubt.
- `answer: {refused: 'No such charge: .*'}`, for MCP: a failed tool whose whole text matches has done nothing, so its budget is given back. List only texts that the server sends before it acts.

In a profile for a REST API:

- Give every parameter of a path a pattern in `params`. Vendors put endpoints such as `/v1/invoices/search` next to `/v1/invoices/{invoice}`.
- List the vendor's own headers that agents need under `headers`, with `send` or `drop`. Calls with any other one are refused. `drop` is only for headers that change nothing. A header that chooses the account, such as `Stripe-Account`, needs `send` and a rule that checks it, for example `args["Stripe-Account"]`.
- If a `POST`, `PUT` or `PATCH` has fields in its query, list them under `query`.

## Changing a pack

- Put hard limits in `DENY` rules, so another pack on the same agent cannot loosen them.
- A quota with `all_connectors: true` is one cap for its tools on every connector. Without it, each connector would need a cap of its own.
- List the argument names a write accepts. Vendors add fields, and a new one should stay blocked until someone has looked at it.
- Add the calls you allow and block to `packs_test.go`.
