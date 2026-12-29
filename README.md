# AuthReins ZTG

ZTG (Zero-Trust Gateway) sits between AI agents and the MCP servers and APIs they call. It checks every tool call against policy, enforces spend limits, pauses risky writes for human approval, and keeps real API keys away from the agent.

**Status:** early development. You can start `ztg-control` and sign in to the console. The gateway itself does not run yet.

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
