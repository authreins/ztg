# Contributing to ZTG

## Setup

You need Go 1.21 or newer and Docker. Go downloads the pinned toolchain, and `make` fetches the linter and sqlc.

```sh
make check      # vet, lint, import boundaries, generated code, race tests (starts the databases)
make check-unit # the same without Docker, so without the database tests
make sqlc       # regenerate the query code after changing a migration or query
make dev-up     # Postgres on localhost:55432, Redis on localhost:56379
make dev-down   # stop them, keep the data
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
