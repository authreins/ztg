# AuthReins ZTG — MVP Milestone Plan

Status Legend: `[ ]` Todo | `[~]` In Progress | `[x]` Verified (`GOWORK=off make check` green + committed)

- [x] **M0 — Repo Scaffold, Guardrails & Tooling**
  - `LICENSE` (Apache-2.0), `CONTRIBUTING.md`, Go 1.27 `go.mod` (`module github.com/authreins/ztg`), `.golangci.yml` (v2 + `depguard` boundaries), `Makefile` (`GOWORK=off` in `check`, plus `fmt`, `sqlc`, `dev-up`, `dev-down`), module `README.md` stubs, local `deploy/oss/docker-compose.dev.yml` (Postgres 18 + Redis 8).
  - Package stubs for `pkg/contracts`, `pkg/ext`, `pkg/app/control`, and `pkg/app/runtime`.
  - `depguard` rules verified to block:
    - `pkg/app/runtime`, `cmd/ztg-runtime`, and `internal/proxy` from importing `internal/store/postgres` or `pgx/v5`.
    - `pkg/ext` from importing `internal/*`, `pgx/v5`, or `go-redis/v9`.
    - Pure domain packages (`internal/{tenant,policy,engine,audit}`) from importing `net/http`, `pgx/v5`, `go-redis/v9`, `pkg/ext`, or `pkg/app/*`.
  - Exit criteria: `GOWORK=off make check` passes cleanly on skeleton; planted forbidden import caught by `depguard` and removed.

- [~] **M1 — Contracts, Postgres 18 RLS/Outbox Schema & 3-Object Policy Engine**
  - `pkg/contracts` + `pkg/ext` + `internal/tenant`: typed IDs, `Cents int64`, `PolicyBundle`, `GracefulDenyPayload`, telemetry DTOs, and fail-closed `ext.Defaults()` (`NoopEntitlements`, `NoopAuditSink`, `ControlHooks`, `RuntimeHooks`).
  - `internal/store/postgres` migrations + `sqlc`: `tenants`, `users_local`, `connectors` (pointers + `lockfile_json` + Connector Profiles), `policy_packs`, `agents` (`max_token_ttl` default `2592000` / 30d, range 15m–90d, `caller_mode`), `agent_pack_attachments`, `tenant_policy_state`, `policy_versions`, `outbox_events`, `hitl_tickets`, `revocations`, monthly partitioned `audit_logs` (with `row_sig`), the `ztg_app` and `ztg_outbox_relay` roles, the pre-login tenant lookup function + `FORCE ROW LEVEL SECURITY` (`SET LOCAL app.current_tenant_id`).
  - `internal/policy`: 3-Object compiler (`Org Guardrails` + `Policy Packs` + narrowing-only `Agent Overrides`), 5 rule categories (`access_surface`, `parameter_guard`, `velocity_quota`, `hitl_escalation`, `context_taint`), `cel-go`, Ed25519 bundle signing, `atomic.Pointer` monotonic swap, and deterministic AST-to-plain-English "Effective Surface" renderer.
  - `packs/`: 3 embedded Starter Packs — `stripe-safe` (Stripe hosted MCP `https://mcp.stripe.com`, explicitly hiding/denying `stripe_api_write`), `alpaca-defensive` (OpenAPI/REST), and `twilio-anti-fraud` (OpenAPI/REST) — plus `internal/audit` secret/PII redactor & SHA-256 hash chain.
  - Exit criteria: table-driven unit tests + RLS isolation test + `GOWORK=off make check` green.

- [ ] **M2 — Redis 8 Coordination Bus, Engine, Auth & Zero-Storage Secrets**
  - `internal/bus/redis`: monotonic Outbox Lua publisher, `XREAD` consumer, atomic Lua quota + kill-switch (`RESERVED -> COMMITTED | RELEASED | IN_DOUBT` where anything not proven rejected pre-execution becomes `IN_DOUBT`, including HTTP 408/409/5xx, timeouts/EOF, JSON-RPC `-32603`/server errors, and MCP HTTP 200 `isError: true` unless matched by Connector Profile), reservation-derived idempotency keys (`ztg_res_<id>`, reused on matching `IN_DOUBT` retries within 10m for `header`/`body_field`; `none` blocks the retry with `IN_DOUBT_CONFLICT`), `context_taint` (30m TTL keyed by `agent_id`, or `(agent_id, human_sub)` for `shared_bot`), cross-replica HITL (~45s hold + persistent `PENDING_APPROVAL` ticket + single-use CAS on `(tenant_id, agent_id, tool_name, canonical_args_sha256)` + post-wait kill-switch recheck), and telemetry/log/audit streams (`XREADGROUP`).
  - `internal/engine`: Chain of Responsibility (`KillSwitch -> ExplicitDeny -> RequireApproval or ExplicitAllow (else DefaultDeny) -> AtomicQuota -> HitlGate`), degraded-Redis semantics (read-only within signed Bundle Lease TTL; writes/quotas fail closed `COORD_UNAVAILABLE`), and audit-queue failure handling (block writes with `AUDIT_UNAVAILABLE`, allow reads with error log + dropped-audit metric).
  - `internal/auth`: revocable, agent-scoped RFC 8693 Ed25519 Delegation JWTs (locked to `agent_id`, signed `trigger` claim never self-reported, default 30d / configurable 15m–90d) + `ext.AuthProvider` interface with the local bcrypt session implementation.
  - `internal/secrets`: `SecretResolver` (`AWSSecretsManagerResolver` via `sts:AssumeRole` + `ExternalId` with `defer clear(buf)`, `LocalEnvResolver`, `MockSandboxResolver`).
  - Exit gate, run before M2 is committed. Every item needs a code reference and fresh test output, and no assertion may be weakened to pass:
    - **Quotas:** 20 goroutines against one cap give exactly `succeeded == 5`, `denied == 15`; org and agent buckets reserve and release in one Lua call; `HEXISTS ztg:{tid}:revoked` runs inside the reservation script.
    - **Settlement:** anything not proven rejected before execution becomes `IN_DOUBT`; cleanup never expires `IN_DOUBT` before the quota window rolls over; `none` blocks matching retries with `IN_DOUBT_CONFLICT`; `header`/`body_field` reuse `ztg_res_<id>` within 10m.
    - **Bundles and streams:** Lua and runtime share the acceptance rule in `docs/ARCHITECTURE.md` §5.1, after signature checks and without recompiling on renewal; only the 5 allowlisted global keys exist; consumers fail closed on a missing or invalid `tid`; no script mixes `ztg:{tid}:*` with global keys.
    - **HITL:** after the ~45s hold or a disconnect, the ticket stays `PENDING` and the quota `RESERVED` until approval, deny, expiry or kill-switch; approval is consumed once by CAS on `(tenant_id, agent_id, tool_name, canonical_args_sha256)`; kill-switch and revocation are rechecked after the wait.
    - **Taint and trigger:** 30m TTL, keyed by `agent_id`, or by `(agent_id, human_sub)` for `shared_bot` when present; `trigger` comes only from the signed JWT.
    - **Degraded mode:** with Redis down, reads continue until the lease expires and writes fail with `COORD_UNAVAILABLE`; when audit `XADD` fails, writes fail with `AUDIT_UNAVAILABLE` and reads continue with an error log and a dropped-audit counter.
    - **Auth:** EdDSA only; reject `alg=none`, `HS256` confusion, wrong `aud`, expired tokens and `act.sub != agent_id`; TTL defaults to 30d within 15m-90d.
    - **Secrets:** resolvers return `[]byte`; STS passes the tenant's `ExternalId`; callers `defer clear(buf)`; a canary secret never appears in errors or logs.
    - **Repo:** no unjustified `nolint`, no floats in money or quota paths, no forbidden imports in pure domain packages, `GOWORK=off make check` green.

- [ ] **M3 — App Builders, Thin Binaries (`ztg-control`, `ztg-runtime`, `ztg-ctl`) & Mock FinOps Upstream**
  - `pkg/app/control` + `cmd/ztg-control` (~40-line shell, `:8080`): Outbox Relay, Audit Worker, Auth middleware, `GET /api/v1/capabilities` (OSS edition flags), REST API (Agents + Clear Taint + Rotate/Revoke, Packs, Policies + `Simulate` + Publish/Rollback, Connectors + Lockfile Quarantine, HITL Approvals, Kill-Switch, Audit + Verify, Runtime Nodes), SSE Live Hub (`/api/v1/stream/live`).
  - `pkg/app/runtime` + `cmd/ztg-runtime` (~40-line shell, `:8443`): Stateless MCP Streamable HTTP (`/t/{slug}/a/{agent_slug}/mcp`, verifying JWT `act.sub == agent_id`, where `agent_id` is looked up from the URL slug) + OpenAPI/HTTP proxy with declarative idempotency injection (`header` | `body_field` | `none`), `tools/list` scrubbing, MCP `notifications/progress` heartbeats during 45s HITL hold, SSRF-safe dialer, per-tenant caps on concurrent calls and held approvals, lockfile quarantine, graceful `isError: true` denials, 30s anti-entropy poll.
  - Tenancy startup rules (`docs/ARCHITECTURE.md` §5.6): create the `default` tenant with local login; refuse to start in multi-tenant mode with `LocalEnvResolver` or `ALLOW_PRIVATE_UPSTREAMS=true`.
  - `cmd/ztg-ctl`: `mint-token`, `simulate`, `verify-audit`.
  - Exit criteria: real MCP client smoke test (`initialize` -> scrubbed `tools/list` -> `tools/call` allow/deny/HITL 45s hold + retry CAS) + `GOWORK=off make check` green.

- [ ] **M4 — Next.js 16 Console (`apps/web`)**
  - Reads `GET /api/v1/capabilities` on load for feature/edition gating; local login, with every session verified in `ztg-control`.
  - Focused views: `/live` (SSE executions + trace drawer), `/approvals` (live HITL queue + countdown), `/agents` (3-Object creator + deterministic plain-English Effective Surface + 1-click `claude mcp add` / Hermes snippets + Rotate/Revoke + Clear Taint + per-agent Kill-Switch), `/policies` (5-category visual builder + YAML + `Simulate` + Publish/Rollback), `/connectors` (BYO Vault AWS STS snippet + Connector Profiles + `ztg.lock.json` quarantine), `/audit` (hash-chain verifier) + `/runtime` (fleet heartbeats & logs).
  - Exit criteria: `npm run lint && npm run typecheck && npm run build` + full browser click-through green.

- [ ] **M5 — OSS Docker Packaging & Distributed E2E Chaos Suite**
  - Shared `deploy/docker/Dockerfile.{control,runtime,web}` and 5-container `deploy/oss/docker-compose.yml` (local login, supports `--scale ztg-runtime=2`). *(Railway SaaS packaging lives in private `ztg-cloud/` when created.)*
  - `tests/e2e/`: 2x `ztg-control` + 2x `ztg-runtime` + Postgres 18 + Redis 8 proving TOCTOU 20x quota race (`== 5`), cross-replica HITL 45s hold + persistent retry CAS + replay/expiry rejection, `IN_DOUBT` settlement on 5xx/MCP `isError`, instant cross-replica kill-switch, degraded-Redis fail-closed writes (`COORD_UNAVAILABLE` / `AUDIT_UNAVAILABLE`), audit tamper detection, and zero secret canary leakage.
  - Exit criteria: full E2E chaos suite green + clean `docker compose up --build` smoke test from scratch.