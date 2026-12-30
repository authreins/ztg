# Contributing to ZTG

## Setup

You need Go 1.21 or newer, Docker, and Node.js 20.9 or newer for the console. Go downloads the pinned toolchain, and `make` fetches the linter and sqlc.

```sh
make check      # vet, lint, import boundaries, generated code, race tests (starts the databases)
make check-unit # the same without Docker, so without the database tests
make check-web  # lint, type-check and build the console (run it when apps/web changes)
make sqlc       # regenerate the query code after changing a migration or query
make dev-up     # Postgres on localhost:55432, Redis on localhost:56379
make dev-down   # stop them, keep the data
```

## Run it from source

```sh
cp deploy/oss/.env.example deploy/oss/.env   # then fill in ZTG_MASTER_KEY
make dev-up
set -a; . deploy/oss/.env; set +a
go run ./cmd/ztg-control                     # prints the setup code
```

In a second terminal, load the same settings and start the console, then open http://localhost:3200:

```sh
set -a; . deploy/oss/.env; set +a
cd apps/web && npm ci && npm run dev
```

Agents connect to `ztg-runtime`, which must not get the master key. Run it in a third terminal, with the same settings:

```sh
export $(go run ./cmd/ztg-ctl public-keys)
env -u ZTG_MASTER_KEY go run ./cmd/ztg-runtime
```

If you lose the password, run `go run ./cmd/ztg-ctl reset-password you@example.com` with the same settings.

With the same settings, `ztg-ctl` also makes agent tokens and tries out calls without the console:

```sh
go run ./cmd/ztg-ctl mint-token my-agent --trigger interactive
go run ./cmd/ztg-ctl simulate my-agent stripe-api create_refund --trigger cron --args '{"charge": "ch_1", "amount": 2000}'
```

## Before you open a pull request

- Read [AGENTS.md](AGENTS.md). Its rules apply to people as well as coding agents.
- For anything larger than a small fix, open an issue first so we can agree on the approach.
- Add a test that fails without your change.
- Make sure `make check` passes.
- Keep the change to one topic.

If a change needs an import that the linter blocks, raise it in the issue. Don't loosen the rule or add `//nolint`.

## License

Contributions are accepted under the [Apache License 2.0](LICENSE).
