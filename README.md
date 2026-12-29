<img src="apps/web/app/icon.svg" width="72" alt="">

# AuthReins ZTG

ZTG (Zero-Trust Gateway) sits between AI agents and the MCP servers and APIs they call. It checks every tool call against policy, enforces spend limits, pauses risky writes for human approval, and keeps real API keys away from the agent.

**Status:** early development. The path below works: Claude Code makes refunds through Stripe's MCP server, and you approve the larger ones. It is made for one computer so far.

## Quick start

About 10 minutes. In the end, Claude Code asks for a refund in a Stripe sandbox, and Stripe gets it only after you approve it.

You need Docker with Compose, [Claude Code](https://claude.com/claude-code), and the secret key of a [Stripe sandbox](https://dashboard.stripe.com/test/apikeys). It starts with `sk_test_`.

> From 2027-01-11, Stripe's MCP server no longer takes such a key, only OAuth or the key of an agent. ZTG has not been tested with an agent's key yet.

### 1. Start it

```sh
git clone https://github.com/authreins/ztg.git
cd ztg/deploy/oss
./setup.sh                     # asks for the Stripe key, builds the images, writes .env
docker compose up -d --wait
docker compose logs ztg-control | grep setup_code
```

Is port 3000 or 8443 taken? Then add `ZTG_CONSOLE_PORT=3001` or `ZTG_GATEWAY_PORT=8444` to `.env`, and run `docker compose up -d --wait` again.

### 2. Set it up

Open http://localhost:3000 and make the admin account with the setup code from the last command. The console then lists five steps:

1. **Add a connector:** leave "Stripe, for Claude Code" selected, choose "A variable on this server", and enter `ZTG_SECRET_STRIPE`. That is the name of the variable, not the key.
2. **Approve its tools:** select all of them. Agents see only what you approve here, and the policy still decides about every call.
3. **Make an agent:** call it "Claude Code" and leave the pack `stripe-safe` ticked.
4. **Publish the policy.** With `stripe-safe`, refunds up to $50.00 go through, larger ones wait for you, and anything above $500.00 is denied.
5. **Connect Claude Code:** make a token, copy the command and run it in your terminal.

### 3. Refund something

Make a payment of $100.00 in the sandbox. Run this in `deploy/oss`, and it prints the payment's ID:

```sh
curl -s https://api.stripe.com/v1/payment_intents \
  -u "$(sed -n 's/^ZTG_SECRET_STRIPE=//p' .env):" \
  -d amount=10000 -d currency=usd -d payment_method=pm_card_visa -d confirm=true \
  -d "automatic_payment_methods[enabled]=true" \
  -d "automatic_payment_methods[allow_redirects]=never" | grep -m1 '"id"'
```

Then start `claude` in the folder where you ran the command from step 5, and ask:

> Use ztg to refund $75.00 of the Stripe payment pi_…

The refund waits under **Approvals**. Approve it, and Claude Code gets Stripe's answer. **Live** shows each step, and **Audit** keeps the record. Ask for $600.00 next and see it denied.

### Afterwards

```sh
docker compose down                                     # stop, and keep everything
git pull && ./setup.sh && docker compose up -d --wait   # update
docker compose exec ztg-control /ztg-ctl reset-password you@example.com
docker compose down -v                                  # delete the database, with the audit log
```

The Stripe key does not have to stay in `.env`: [keep it in AWS Secrets Manager](deploy/AWS.md), and ZTG reads it only for the moment of a call.

Keep `.env` safe: it holds the master key. If you lose that, every agent needs a new token, and the audit log can no longer be checked. ZTG listens only on this computer, over plain HTTP. See [deploy/README.md](deploy/README.md) before you change that.

## Layout

| Path | Contents |
| --- | --- |
| `cmd/` | Entrypoints: `ztg-control`, `ztg-runtime`, `ztg-ctl` |
| `internal/` | Private packages, one per domain |
| `pkg/` | The public Go API: `contracts`, `ext`, `app` |
| `packs/` | Starter policy packs |
| `apps/web/` | Next.js console |
| `deploy/` | Dockerfiles and the self-hosted stack |
| `tests/e2e/` | Black-box distributed tests |

## Development

Requires Go 1.21 or newer; Go downloads the pinned toolchain automatically.

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md) to get set up and run it from source, [AGENTS.md](AGENTS.md) for the engineering rules and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design.

## License

Apache-2.0. See [LICENSE](LICENSE).
