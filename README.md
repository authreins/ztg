<img src="apps/web/app/icon.svg" width="72" alt="">

# AuthReins ZTG

**Deterministic spend caps, human approvals, and zero-storage secrets for autonomous AI agents.**

ZTG (Zero-Trust Gateway) is an Apache-2.0 proxy that sits between AI agents (Claude Code, Hermes, OpenClaw, n8n, or any Streamable HTTP MCP / REST client) and the tools they call. It enforces deterministic YAML + CEL policies, atomic Redis Lua spend caps, `IN_DOUBT` safety, Shadow Mode, tool quarantine, human-in-the-loop approvals, and signed audit chains—without ever handing raw API keys to the agent.

[Website](https://authreins.com) · [Enterprise & Cloud](https://authreins.com/enterprise) · [OSS vs. Enterprise](https://authreins.com/pricing) · [Architecture](docs/ARCHITECTURE.md)

**Status:** early development. The path below works end-to-end: Claude Code makes refunds through Stripe's MCP server, you approve larger ones in the console, and real keys stay out of the agent and database. Single-host Docker Compose setup so far.

## How ZTG Works

![AuthReins ZTG — Split-Plane Architecture](docs/images/architecture.jpg)

## Starter Packs

| Pack | Status | Connector(s) | What it enforces |
| :--- | :--- | :--- | :--- |
| [`stripe-safe`](packs/stripe-safe.yaml) | Available | `stripe` (MCP), `stripe-api` (REST) | Invoice reads allowed; USD refunds <= $50 allowed, > $50 require HITL approval, > $500 denied; payouts/payment links denied; $1,000 / 24h cap |
| `alpaca-defensive` | Planned | — | Planned starter pack |
| `twilio-anti-fraud` | Planned | — | Planned starter pack |

You can also connect any custom MCP server or REST API today with your own Connector Profiles and YAML packs. See [`packs/README.md`](packs/README.md).

## Quick start

About 10 minutes. In the end, Claude Code asks for a refund in a Stripe sandbox, and Stripe receives it only after you approve it.

You need Docker with Compose, [Claude Code](https://claude.com/claude-code), and the secret key of a [Stripe sandbox](https://dashboard.stripe.com/test/apikeys). It starts with `sk_test_`.

> From 2027-01-11, Stripe's MCP server no longer takes such a key, only OAuth or the key of an agent. ZTG has not been tested with an agent's key yet.

### 1. Boot the stack

```sh
git clone https://github.com/authreins/ztg.git
cd ztg/deploy/oss
./setup.sh                     # asks for the Stripe key, builds the images, writes .env
docker compose up -d --wait
docker compose logs ztg-control | grep setup_code
```

Is port 3000 or 8443 taken? Add `ZTG_CONSOLE_PORT=3001` or `ZTG_GATEWAY_PORT=8444` to `.env`, and run `docker compose up -d --wait` again.

### 2. Attach `stripe-safe` in Shadow or Enforce mode

Open http://localhost:3000 and make the admin account with the setup code from step 1. The console then walks through five steps:

1. **Add a connector:** leave "Stripe, for Claude Code" selected, choose "A variable on this server", and enter `ZTG_SECRET_STRIPE` (the variable name, not the key—or configure [AWS Secrets Manager](deploy/AWS.md)).
2. **Approve its tools:** select the tools you want exposed. Unlisted upstream tools stay quarantined, and policy still decides every call.
3. **Make an agent:** call it "Claude Code" and leave `stripe-safe` ticked (start in **Shadow Mode** to observe without blocking, or **Enforce** to guard live).
4. **Publish the policy:** under `stripe-safe`, refunds up to $50.00 go through, larger ones wait for you, and anything above $500.00 is denied.
5. **Connect Claude Code:** mint a revocable token, copy the `claude mcp add` command, and run it in your terminal.

### 3. Test an approval & denial

Make a $100.00 test payment in the sandbox. Run this in `deploy/oss` to print the payment ID:

```sh
curl -s https://api.stripe.com/v1/payment_intents \
  -u "$(sed -n 's/^ZTG_SECRET_STRIPE=//p' .env):" \
  -d amount=10000 -d currency=usd -d payment_method=pm_card_visa -d confirm=true \
  -d "automatic_payment_methods[enabled]=true" \
  -d "automatic_payment_methods[allow_redirects]=never" | grep -m1 '"id"'
```

Then start `claude` in the folder where you ran step 5, and ask:

> Use ztg to refund $75.00 of the Stripe payment pi_…

The refund waits under **Approvals**. Approve it, and Claude Code receives Stripe's response. **Live** shows each step, and **Audit** keeps the signed hash-chained record. Ask for $600.00 next and see it denied.

### Useful commands

```sh
docker compose down                                     # stop, and keep everything
git pull && ./setup.sh && docker compose up -d --wait   # update
docker compose exec ztg-control /ztg-ctl reset-password you@example.com
docker compose down -v                                  # delete the database, with the audit log
```

The Stripe key does not have to stay in `.env`: [keep it in AWS Secrets Manager](deploy/AWS.md), and ZTG reads it into RAM only for the moment of an approved call before wiping it with `defer clear(buf)`.

Keep `.env` safe: it holds the master key. If you lose that, every agent needs a new token, and the audit log can no longer be verified. ZTG listens only on localhost over plain HTTP by default—see [deploy/README.md](deploy/README.md) before exposing it.

## Enterprise & Managed Cloud

Core security—policy engine, spend caps, `IN_DOUBT` safety, HITL console, AWS Secrets Manager fetch, tool quarantine, signed audit chain, and kill-switch—is forever free under Apache-2.0 with zero telemetry.

Rolling ZTG out across teams or regulated environments? See [authreins.com/enterprise](https://authreins.com/enterprise) and [authreins.com/pricing](https://authreins.com/pricing) for planned Cloud & Enterprise capabilities (SAML/SCIM, Slack/Teams approvals, SIEM/WORM audit streaming, additional secret vaults, Terraform provider, and managed HA hosting).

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
GOWORK=off make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md) to get set up and run from source, [AGENTS.md](AGENTS.md) for the engineering rules, and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design.

## License

Apache-2.0. See [LICENSE](LICENSE).
