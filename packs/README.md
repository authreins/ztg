# packs

Starter Policy Packs and Connector Profiles, embedded into the binaries.

| Pack | Connector names it expects | What it allows |
| :--- | :--- | :--- |
| `stripe-safe` | `stripe` (hosted MCP), `stripe-api` (REST) | Invoice reads, USD refunds up to $50, up to $500 with approval, $1,000 a day |
| `alpaca-defensive` | `alpaca` | Limit buys of plain stocks up to $1,000, up to $5,000 with approval, $10,000 a day; sales with approval |
| `twilio-anti-fraud` | `twilio` | Texts to the US and its territories, Canada and the UK, 20 an hour; calls with approval |

The secret of a connector is one value:

| Connector | Secret |
| :--- | :--- |
| `stripe`, `stripe-api` | the API key |
| `alpaca` | `KEY_ID:SECRET_KEY` |
| `twilio` | `API_KEY_SID:API_KEY_SECRET`, or `ACCOUNT_SID:AUTH_TOKEN` |

`profiles/` holds one Connector Profile per vendor API. It names the tools, says which are reads, and maps arguments to attributes such as `call.amount_cents`. A dot leads into an object: `amount: {minor_units: payment.amount}`. See `internal/policy/profile.go` for the fields. Tenants write their own profiles in the same format.

In a profile for a REST API:

- Give every parameter of a path a pattern in `params`. Vendors put endpoints such as `/v1/invoices/search` next to `/v1/invoices/{invoice}`.
- List the vendor's own headers that agents need under `headers`, with `send` or `drop`. Calls with any other one are refused. `drop` is only for headers that change nothing. A header that chooses the account, such as `Stripe-Account`, needs `send` and a rule that checks it, for example `args["Stripe-Account"]`.
- If a `POST`, `PUT` or `PATCH` has fields in its query, list them under `query`.

## Changing a pack

- Put hard limits in `DENY` rules, so another pack on the same agent cannot loosen them.
- List the argument names a write accepts. Vendors add fields, and a new one should stay blocked until someone has looked at it.
- Add the calls you allow and block to `packs_test.go`.
