# AuthReins ZTG — Engineering Baseline & Hard Invariants

## Holistic Context (Read Before Any Multi-File Task)
- Product & Architecture Blueprint: `docs/ARCHITECTURE.md`
- Active Milestone Tracker: `docs/MVP_PLAN.md`
- Module Path & License: `github.com/authreins/ztg` (Apache-2.0 public OSS core; private `ztg-cloud` imports only `pkg/*`).
- Layout: `pkg/{contracts,ext,app}`, `internal/{tenant,auth,policy,engine,proxy,secrets,audit,store/postgres,bus/redis}`, `packs/`, `cmd/{ztg-control,ztg-runtime,ztg-ctl}`, `apps/web`, `deploy/{docker,oss}`.

## 1. Think & Trace Before Editing
- Never assume silently. State assumptions explicitly; if a request is ambiguous or has a simpler path, surface options and ask before writing code.
- Never be lazy about reading: trace the real flow end-to-end (callers, tests, config, exports, failure modes) before choosing a fix. Run `go doc` on unfamiliar library APIs before coding.
- **When to escalate to `/build-feature`:** For any multi-file feature, schema/API change, architectural change, or non-trivial bug, invoke `build-feature` before writing code. Handle small, well-scoped edits inline using the rules below.

## 2. The 7-Rung Reuse Ladder (Stop at the First Rung That Holds)
1. **Does it need to exist?** Skip speculative features, flags, or configurability nobody asked for; note them in one line.
2. **Already in this codebase?** Reuse existing helpers, services, or UI components matching surrounding conventions.
3. **Standard library or platform native?** Prefer Go stdlib (`net/http`, `crypto/ed25519`, `log/slog`), SQL/Redis primitives, or native HTML over custom code.
4. **Already-installed dependency?** Use it; never add a new dependency for what a few lines can do.
5. **One clear line?** Use it (only if readable at a glance).
6. **Minimum working code:** Write the smallest complete implementation. No single-implementation interfaces (outside `pkg/ext` and consumer I/O mocks), no factories for one type, no pass-through wrappers, no "for later" scaffolding.
7. **Track deliberate shortcuts:** Mark known ceilings inline with `// shortcut: <limit>, revisit when <trigger>`.

## 3. Surgical Changes & ZTG Non-Negotiables
- Every changed line must trace directly to the user's request. Do not reformat, tidy, or refactor unrelated code.
- Remove orphans *your* edits created; mention pre-existing dead code instead of deleting it unasked.
- **Bug fixes:** Grep every caller of the affected function and fix the root cause once in shared code—never patch symptoms.
- **Strict Package, Plane & Open-Core Isolation:**
  - `pkg/contracts` (stdlib only) and `pkg/ext` (extension interfaces + fail-closed `Noop*` defaults; zero `pgx`, `go-redis`, or `internal/*` imports) are the ONLY public contracts for `ztg-cloud`.
  - `pkg/app/control` (`NewControlApp`) and `pkg/app/runtime` (`NewRuntimeApp`) are the ONLY `pkg/` packages that wire `internal/*`. `cmd/ztg-control` and `cmd/ztg-runtime` stay ~40-line shells calling their `pkg/app` builder with `ext.Defaults()`.
  - `pkg/app/runtime`, `cmd/ztg-runtime`, and `internal/proxy` MUST NEVER import `internal/store/postgres` or `pgx/v5` (zero Postgres on hot path).
  - Pure domain packages (`internal/tenant`, `internal/policy`, `internal/engine`, `internal/audit`) MUST NEVER import `net/http`, `pgx`, or `go-redis`.
  - Organize `internal/` by domain only—never by technical layer (`handlers/`, `models/`, `services/`).
  - `apps/web` talks ONLY to `ztg-control` (REST + SSE), reads `GET /api/v1/capabilities` for feature gating, and NEVER talks directly to `ztg-runtime`.
  - **Workspace hygiene:** Never commit `go.work` into `ztg/`, and never add `replace` directives to `go.mod`.
- **Fail-Closed Security & Concurrency Rules (Zero Shortcuts):**
  - Default authorization decision is ALWAYS `DENY`; zero-value enums (`iota == 0`) and OSS `ext.Entitlements` MUST fail closed.
  - Use integer `Cents int64` for all money/quotas—NEVER `float64`. Reject unknown YAML/JSON fields strictly (`KnownFields(true)`, `DisallowUnknownFields()`).
  - Multi-tenancy from Day 0: every DB tx executes `SET LOCAL app.current_tenant_id = $1` under a non-superuser role with `FORCE ROW LEVEL SECURITY`; every Redis key uses `ztg:{tenant_id}:...`, except the global bus keys allowlisted in `docs/ARCHITECTURE.md` §5.6, whose stream entries must carry a validated `tid`.
  - Policy/kill-switch changes NEVER write directly to Redis from HTTP handlers: write Postgres + `outbox_events` in one tx → Outbox Relay → Redis Lua monotonic version guard → `XREAD` → `atomic.Pointer`.
  - Zero-storage secrets: never persist customer API keys in Postgres, Redis, or logs; fetch into `[]byte` and `defer clear(buf)`.
  - Use standard security vocabulary only: Policy, Rule, Pack, Agent, Quota, Approval, Connector, Kill-Switch.

## 4. Verification & Sign-Off
- Turn every task into a verifiable check and loop until green. Mandatory gate before declaring done:
  `GOWORK=off make check` (`go vet ./...`, `golangci-lint run ./...`, `go test -race -count=1 ./...`, plus `apps/web` lint/typecheck/build when touched).
- Never silence failures with unjustified `//nolint`, weakened test assertions, or disabled `-race`. Never claim "done" without fresh command output proving it.
- End every code reply with 1–2 crisp lines: **Skipped** (simpler path taken or deferred) and **Risk / Unchecked** (anything the founder should verify).