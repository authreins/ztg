# AuthReins ZTG — Holistic Architecture & MVP Spec

## 1. Product Thesis & Core Wedge
**AuthReins ZTG (Zero-Trust Gateway)** is an Apache-2.0 open-source core and cloud-extensible runtime security proxy and zero-storage credential broker for autonomous AI agents (Claude Code, Hermes Agent, OpenClaw, n8n) calling MCP servers and OpenAPI/REST APIs.

**The Problem:** Connecting autonomous agents to production tools (Stripe, internal APIs, databases) typically means handing them raw, over-privileged API keys. One prompt injection, hallucination, or concurrent retry loop can leak secrets, drain funds, or exfiltrate customer data.

**MVP Wedge:**
1. **Zero raw keys on the agent:** Agents hold only revocable, agent-scoped Ed25519 Delegation JWTs (RFC 8693 `sub` + `act.sub`) locked to a dedicated Agent endpoint—never raw upstream credentials.
2. **Zero-storage secrets:** ZTG never persists customer API keys in PostgreSQL or Redis. It fetches them live into RAM at execution time (AWS Secrets Manager via `sts:AssumeRole` + per-tenant `ExternalId`, local env for Docker OSS, or built-in Mock FinOps Sandbox), injects them exclusively on approved outbound calls, and wipes the byte slice via `defer clear(buf)`.
3. **Race-proof financial & parameter guardrails:** Deterministic YAML + `cel-go` rules, atomic Redis Lua rolling dollar/rate quotas across parallel calls, synchronous-to-async HITL approvals, `ztg.lock.json` schema-drift quarantine, and tamper-evident per-tenant SHA-256 hash-chained audit logs.

---

## 2. Open-Core Module & Two-Repo Boundary
ZTG is designed as an **Apache-2.0 public core** (`github.com/authreins/ztg`) that a future **private repository** (`github.com/authreins/ztg-cloud`) imports as a standard Go module. During local cross-repo development, an untracked parent `go.work` links both repos; CI always builds with `GOWORK=off` and zero `replace` directives.

```text
authreins/                              # Local workspace folder (NOT a Git repo)
├── go.work                             # Local-only: `use (./ztg ./ztg-cloud)` — NEVER commit
├── ztg/                                # PUBLIC repo: github.com/authreins/ztg (Apache-2.0)
│   ├── pkg/contracts/                  # Public wire DTOs, typed IDs, PolicyBundle, Telemetry (stdlib only)
│   ├── pkg/ext/                        # Public extension interfaces + fail-closed Noop* defaults (no pgx/redis/internal)
│   ├── pkg/app/control/                # Control Plane composition root: NewControlApp(cfg, ControlHooks)
│   ├── pkg/app/runtime/                # Runtime Plane composition root: NewRuntimeApp(cfg, RuntimeHooks) — ZERO pgx
│   ├── internal/                       # Compiler-blocked domain packages (tenant, auth, policy, engine, proxy, secrets, audit, httpjson, store/postgres, bus/redis)
│   ├── packs/                          # Embedded YAML Starter Pack (stripe-safe)
│   ├── cmd/                            # Thin ~40-line shells (ztg-control, ztg-runtime, ztg-ctl)
│   ├── apps/web/                       # Next.js 16 console (reads GET /api/v1/capabilities)
│   └── deploy/{docker,oss}/            # Shared Dockerfiles + 5-container OSS Docker Compose
└── ztg-cloud/                          # PRIVATE repo: extends the core through pkg/* only
```

### Public Extension Seam (`pkg/ext` & `pkg/app/*`)
* **`pkg/app` is strictly split into `pkg/app/control` and `pkg/app/runtime`** so `cmd/ztg-runtime` never transitively links `internal/store/postgres` or `pgx/v5` (`depguard` in `.golangci.yml` blocks direct imports; `make boundaries` blocks indirect ones).
* **`pkg/ext` exposes compact, fail-closed contracts:** `Entitlements` (OSS defaults return `false` for all EE flags), `AuthProvider`, `AuditSink`, `ApprovalNotifier`, `SecretResolver`, `ControlHooks`, and `RuntimeHooks`.
* **Server-Side Capability Gating:** `ztg-control` exposes `GET /api/v1/capabilities` returning `{"edition": "oss", "features": {"sso_saml": false, "scim": false, "custom_rbac": false, "siem_export": false, "multi_approver": false, "compliance_pdf": false}}`. `apps/web` reads this on load so future EE features plug in cleanly without rewriting the OSS console. The edition's name comes from `ControlHooks.Edition`, and it needs a sign-in like every other route.

---

## 3. The 3-Object Policy Model (Zero Heavy RBAC in MVP)
Rather than forcing users through multi-table IAM role hierarchies, ZTG models authorization with three composable objects compiled into one Ed25519-signed `PolicyBundle`:

1. **Org Guardrails (Global Baseline, Always On):** Tenant-wide hard `DENY` rules and hygiene applied to every agent (e.g., always hide `export_all_customers`, block unattended `cron` writes). No Policy Pack or Agent override can ever bypass an Org Guardrail `DENY`.
2. **Policy Packs (Reusable Allocation Unit):** Built-in Starter Packs plus user-created custom packs. Packs bundle rules across **5 rule categories**:
   * `access_surface`: Tool visibility (`tools/list` scrubbing) and basic read/write permissions.
   * `parameter_guard`: Deterministic `cel-go` checks on tool arguments (amounts, symbols, currencies, country prefixes).
   * `velocity_quota`: Atomic rolling financial ceilings and rate limits across parallel calls.
   * `hitl_escalation`: Thresholds that pause execution for signed human approval.
   * `context_taint`: Runtime posture rules based on signed trigger type (`interactive` | `cron` | `webhook`) or untrusted-read taint state.
3. **Agent Connections (`agents`):** Named connection profiles (e.g., `claude-finops`, `hermes-support`, `n8n-refunds`) with:
   * Dedicated MCP endpoint (`/t/{tenant_slug}/a/{agent_slug}/mcp`) + cryptographically bound JWT (`act.sub == agent_id`; URL/JWT mismatch fails closed).
   * `caller_mode`: `single_owner` (coding agent) | `shared_bot` (multi-user Slack/Teams bot passing `human.groups` / `human.sub` claims to prevent confused-deputy escalation) | `autonomous` (unattended workflow/cron).
   * Attached Policy Packs + optional **narrowing-only** overrides (lower caps, or extra denies, hides or approvals only; an override can never contain `ALLOW`).
   * **Deterministic Plain-English Summary:** Rendered directly from the compiled rule AST (zero LLM involved) to display an exact, hallucination-free *"Effective Surface"* preview on every Agent page.

### Evaluation Precedence & Graceful Denials
Strict Chain of Responsibility order:
`KillSwitch -> Explicit DENY (Org / Pack / Agent) -> REQUIRE_APPROVAL or ALLOW match (neither = Default DENY) -> Atomic Quota -> HITL Gate (REQUIRE_APPROVAL only) -> Execute`

* **Effect precedence:** `Explicit DENY` > `REQUIRE_APPROVAL` > `ALLOW` > `Default DENY`. `REQUIRE_APPROVAL` is a conditional allow, so it needs no separate `ALLOW` rule.
* This match comes before quota and approval, so a call no rule permits never reserves budget or asks a person to approve it.
* **Only Packs grant access:** an `ALLOW` or `REQUIRE_APPROVAL` rule makes a tool usable only when it comes from a Pack. In Org Guardrails and Agent overrides, `ALLOW` is rejected and `REQUIRE_APPROVAL` only adds an approval step to tools that a Pack already grants.
* **Connector scope:** every Pack rule applies to one connector, its own or the Pack's default, so two connectors with the same tool name never share a grant.
* **Several packs on one agent:** the strictest effect wins and every matching quota applies.
* **`tools/list` visibility:** a tool is hidden if an unconditional `DENY` (empty `when`) matches it, if no `ALLOW` or `REQUIRE_APPROVAL` rule matches it, or if it is not approved in `ztg.lock.json`. A `DENY` that depends on arguments leaves the tool visible.
* **Rule evaluation errors fail closed:** `when` is evaluated only after the tool and subject match. If it cannot be evaluated, the call is denied with `status: "RULE_EVAL_ERROR"` and `retryable_with_modification: true`, naming the missing field without exposing CEL internals. Rules must guard optional fields with `has(args.field)`. Arguments with duplicate JSON keys are rejected, because an upstream could read them differently.
* Supports **Shadow Mode** (observe-only logging) and **Enforce Mode** per Agent. Shadow Mode records what the rules, quotas, approvals and duplicate checks would have done, and lets the call through. A kill-switch, a missing policy, and a write that cannot be tracked or audited still stop it.
* **What the agent sees:** `status` is one of `POLICY_DENIED`, `RULE_EVAL_ERROR`, `POLICY_UNAVAILABLE`, `AGENT_REVOKED`, `QUOTA_EXCEEDED`, `PENDING_APPROVAL`, `APPROVAL_DENIED`, `APPROVAL_EXPIRED`, `IN_DOUBT_CONFLICT`, `CALL_IN_PROGRESS`, `COORD_UNAVAILABLE`, `COORD_UNINITIALIZED`, `AUDIT_UNAVAILABLE`, `UPSTREAM_UNAVAILABLE`, `SECRET_UNAVAILABLE`, `OUTCOME_UNKNOWN`, `ANSWER_WITHHELD`, `INVALID_ARGUMENTS`, `TOO_MANY_CALLS`, `CANCELED` or `INTERNAL_ERROR`. Internal error texts go only to the log.
* **Order around the call:** after the last checks in Redis (`Send`, §5.3), the audit event is queued, the taint is set if the answer is untrusted, and only then is the upstream dialed. A second audit event records the outcome of a tracked call.
* All policy denials return a valid MCP JSON-RPC response (`isError: true`) containing a structured `GracefulDenyPayload` (`status`, `audit_id`, `retryable_with_modification`, `violations`) so clients like Claude Code, Hermes, and n8n self-correct or halt cleanly without crashing.

---

## 4. The Starter Pack & Connector Profiles
Vendor `stdio` subprocesses are kept out of multi-tenant `ztg-runtime` containers. Each connector defines a declarative **Connector Profile** mapping vendor tool names/operations into canonical fields (`action_class`, `amount_cents`, `currency`, `symbol`, `order_type`), definite pre-execution rejection codes, and idempotency-key injection strategy (`header` | `body_field` | `none`):

| Starter Pack | MVP Transport Target | Key Guardrails |
| :--- | :--- | :--- |
| **`stripe-safe`** | Stripe Hosted MCP (`https://mcp.stripe.com`) for documentation, approved reads and refunds, and Stripe's REST API through the OpenAPI proxy for invoices and refunds | Allows `stripe_api_write` only with `stripe_api_operation_id: PostRefunds` and denies every other write, payouts and payment links; auto-allows invoice reads; requires an amount, because Stripe refunds the whole payment without one; enforces refund caps + HITL band, with one daily cap over both connectors. Amounts count as USD, which is approximate for payments in other currencies. Supports Stripe Agent API keys / OAuth. |

* **Starter Packs are templates:** choosing one copies it into the tenant's own `policy_packs`, where the tenant can edit it. An agent only ever uses a tenant's copy, so a ZTG upgrade never changes anyone's rules. The copy records its template's name and hash, which lets the console offer a newer version.
* **Unknown stays blocked:** a profile leaves out any attribute it cannot read for certain, and a rule or cap that needs it then denies the call. A tool that the profile does not list counts as a write, and its result counts as untrusted content, which taints the agent.
* **Adding a connector (M3 API, M4 console):** the operator enters the URL and where the secret lives, never the secret itself. ZTG lists the tools, all quarantined. The operator marks each one as read, write or delete and names the amount field. From that, ZTG drafts a Connector Profile and a pack (reads allowed, writes with approval, deletes denied) for the operator to check, save, simulate and publish. A tool's answers count as untrusted unless the operator says otherwise. Hints from the server itself, such as MCP's `readOnlyHint`, are shown as suggestions only.
* **Profiles:** the built-in ones cannot be changed. A tenant's own are in `connector_profiles`. An amount can sit inside an object (`payment.amount`) or be a JSON decimal of up to 15 digits; amounts inside lists cannot be read and count as missing.
* **OpenAPI arguments** are the path, query and body parameters together, and the vendor's own headers that the profile passes on.
* **No name twice:** a call is refused if its arguments have the same name twice, at any depth and also if only the case differs. This holds for MCP, JSON bodies, forms and queries, and across the parts of one request.

* **The MCP endpoint** of an agent offers the tools of all MCP connectors as `{connector}__{tool}`, such as `stripe__get_balance_summary`. The prefix is always there, so a name does not change when a connector is added. Rules and the audit log keep the two names apart. The tools of a REST API are not listed there.
  * **Protocol:** Streamable HTTP without sessions, for MCP `2026-07-28` and older versions, so any replica can answer any request. Only tools are passed on: no resources, prompts, sampling or requests for more input.
  * **Towards the server,** every call has a session of its own, so agents never share one. ZTG never sends a call twice by itself. It takes a call as not sent only if no connection was made, and withholds an answer that repeats the connector's key. The key goes out as a bearer token.

* **The REST endpoint** of an agent, `/t/{slug}/a/{agent}/http/{connector}/`, stands for the connector's base URL. The agent makes the vendor's own requests there, with its ZTG token as the bearer token.
  * **Only listed operations:** method and path must match exactly one operation of the Connector Profile. `/orders/open` comes before `/orders/{id}`. If two match and neither is narrower, the call is denied. So is one whose path parameter, once decoded, has a `/`, `\`, `?`, `#`, `%`, `;`, white space, a control or invisible character, or is `.` or `..`. Such calls are audited as `unlisted_route`.
  * **IDs must look like IDs:** an operation's `params` holds a pattern for each parameter of its path, such as `{invoice: "in_[A-Za-z0-9_]{1,250}"}`. Without one, `/invoices/{invoice}` is also `/invoices/search`. The built-in profiles have one for every parameter, and your own should too.
  * **What goes out is what was checked:** the request is put together from the parsed arguments. A body is JSON or a form. `metadata[order]=1` counts as a field of the object `metadata`, and `expand[]=a` as a list. Values of a query or form are always text. The fields of a `POST`, `PUT` or `PATCH` must be in the body, except those that the operation lists under `query`, and a `GET` or `DELETE` has no body. A vendor could ignore a field in the wrong place, after the rules have relied on it.
  * **No header is lost silently:** ZTG knows the usual transport headers, such as `User-Agent`, `X-Forwarded-For` or `traceparent`, and passes on none of them but `Accept`. A profile lists the vendor's own under `headers`: `send` passes one on and shows it to the rules as an argument, and `drop` is for statistics and the like. Any other header, such as `Stripe-Account`, `Cookie` or `If-Match`, stops the call with `400 INVALID_ARGUMENTS`, because the call would mean something else without it. MCP servers get no headers from the agent, so there a tool call with such a header is always refused.
  * **Unclear requests are audited** with the method, the path and the reason, but not with the values.
  * **The key:** the profile's `auth` says how the vendor wants it: `bearer` (the default), `basic` with a secret like `user:password`, or `headers` with one part of the secret for each, separated by colons.
  * **The answer** is the vendor's: status, body and a few harmless headers. Redirects are not followed. ZTG's own answers have the header `Ztg-Status` and the same JSON as MCP denials. They use `400` for unclear arguments, `403` for all that the policy decides, also `PENDING_APPROVAL`, `409` for calls in doubt or in progress, `429` for too many calls, `502` if the vendor gave no usable answer, and `503` if ZTG cannot decide or the vendor refuses the key. Clients that repeat a call after a `5xx` by themselves are safe: ZTG blocks the second one, or sends it with the same idempotency key if the vendor recognizes that.
  * *(// shortcut: answers are read to their end first, up to 8 MB. There are no uploads, downloads or streams, and nothing tells a waiting client that its call is still alive.)*

Any newly discovered upstream MCP tool not yet approved in `ztg.lock.json` is automatically **quarantined** (hidden from `tools/list` and blocked on `tools/call`) until an operator approves it.

* **Where it is:** `ztg.lock.json` is the column `connectors.lockfile_json`. For each tool it holds what the upstream offered last, and what was approved, by whom and when.
* **An approval is for one definition:** it pins the SHA-256 of everything an agent can see of the tool (name, title, description, schemas, annotations), and the operator must send back the hash they looked at. If the upstream changes any of it, the runtimes block the tool until somebody approves the new definition. The API shows both.
* **On every call,** the runtime compares the approved hash with what the server offers. It asks the server at most once a minute, so a changed tool can still be called for up to that long. A server that cannot be asked gets no calls. This also holds for agents in shadow mode, and again after a wait for approval.
* **Another address** may be another server, so changing a connector's URL drops its approvals. An upstream that stops offering a tool does not, so a short failure loses nothing.
* **REST APIs** have no list of tools. Theirs are the operations of the Connector Profile, each pinned with its method and path.
* **Listing** is done by `ztg-control`, with the key as a bearer token, 20 seconds at most and at most 500 tools. Error messages never quote the upstream, which could repeat the key.

---

## 5. Split-Plane Architecture & Distributed Event Flows

```text
[MCP / HTTP Agent] --(Ed25519 JWT)--> [ztg-runtime :8443 (1..N)] --(Live Vault Key)--> [Upstream MCP / API]
                                                |      ^
                        (Lua Quotas, Taint,     |      | (XREAD Policy/KillSwitch,
                         HITL, Audit & Live)    |      |  30s Anti-Entropy Poll)
                                                v      |
                                         [Redis 8 Coordination Bus]
                                                ^      |
                           (Outbox Relay Lua,   |      | (XREADGROUP Audit Worker,
                            HITL Wakeup)        |      v  Runtime Heartbeats)
[Next.js Console :3000] --(REST/SSE)--> [ztg-control :8080] <--> [PostgreSQL 18 (RLS + Outbox + Audit)]
```

### 5.1 Policy & Kill-Switch Invalidation (Zero DB on Hot Path)
1. **ACID Outbox:** `ztg-control` increments `tenant_policy_state.active_version` (`SELECT ... FOR UPDATE`), compiles and signs the Ed25519 `PolicyBundle` (including lease TTL), and inserts into `policy_versions` (or `revocations`) + `outbox_events` in one Postgres transaction.
2. **Distributed Relay:** Every `ztg-control` replica polls `outbox_events` every 200 ms with `FOR UPDATE SKIP LOCKED` and executes a Redis Lua script, touching only `ztg:{tid}:*` keys, that updates `ztg:{tid}:bundle:latest` **only if the new bundle passes the acceptance rule below**. It then issues a separate `XADD ztg:events:policy MAXLEN ~ 10000`, and only after that marks the outbox row published. Keeping the `XADD` out of the script avoids cross-slot Lua errors. If a relay crashes between the two steps, the retry finds `new_version == current_version` and must still `XADD`; consumers ignore duplicates by version. The event names only the tenant; the runtime then reads `ztg:{tid}:bundle:latest`. An event that keeps failing never holds back later ones, such as a kill-switch.
3. **Replayable Consumption & Atomic Swap:** Each `ztg-runtime` replica maintains its own `XREAD` cursor per stream, sets it before it loads the current state, verifies the Ed25519 signature first, applies the acceptance rule below, compiles CEL, and swaps `atomic.Pointer[CompiledBundle]`.
4. **Anti-Entropy Safety Net:** Every 30s (with jitter), each runtime checks version hashes against Redis / `ztg-control` (`/internal/v1/bundles/versions`) to self-heal after cold boots or Redis flushes.
   * **Heartbeats:** every 10 s, each runtime writes to `ztg:runtime:nodes` who it is and, for each tenant it serves, the policy version in use, the calls in progress, those that wait for a person, and the audit events it could not queue, together with its own last log lines. `GET /api/v1/runtimes` shows a runtime as offline after 35 s without a beat and forgets it after an hour. One that stops on purpose removes itself at once. The age comes from the clock of Redis, so the servers' clocks do not matter. A tenant sees all runtimes, but only its own numbers, and no host names or log lines of the runtimes if there are several tenants.
5. **Kill-Switch:** Propagated via `ztg:events:killswitch` (< 2ms to runtime RAM) **and** checked inside the atomic Redis Lua quota script (`HEXISTS ztg:{tid}:revoked`) for zero propagation window on financial writes. Turning it on also releases every reserved call of that target that was not sent yet, and ends its approvals. Changes are ordered by outbox ID, so a late delivery cannot undo a newer one. A revoked token can never be restored.
6. **Acceptance Rule & Lease Renewal:** the Redis Lua guard and `ztg-runtime` both accept a bundle only if `new.version > cur.version`, or if `new.version == cur.version && new.policy_sha256 == cur.policy_sha256 && new.lease_expires_at > cur.lease_expires_at`.
   * `policy_sha256` covers the policy without its lease times and is copied unchanged on renewal. The signature covers both the hash and the expiry.
   * Redis cannot check Ed25519 signatures, so `ztg-control` verifies the bundle before calling the script, and every runtime verifies it again.
   * A renewal only extends the lease. The runtime does not recompile CEL, and nothing is added to `active_version`, `policy_versions` or `audit_logs`.
   * **Push:** a lease lasts one hour, which is how long runtimes keep working without `ztg-control`. It re-signs and refreshes a bundle once less than half of its lease remains, but only if the stored policy was signed with its own key. **Pull:** `/internal/v1/bundles/*` re-signs on demand, so a polling runtime always gets a fresh lease.
   * The guard is idempotent: when several `ztg-control` replicas renew at once, the longest lease wins and the rest do nothing.

7. **Drafts & Publishing:** agents, packs and guardrails in Postgres are a draft. Editing them changes nothing for the runtimes until an admin publishes.
   * `GET /api/v1/policy` shows, for each agent, the published and the draft Effective Surface, and a hash of the draft. `POST /api/v1/policy/publish` must send that hash back and is refused with `DRAFT_CHANGED` if anything changed in between, so nobody can publish what they have not seen.
   * Connectors are part of the draft and of the bundle: address, pointer to the secret, Connector Profile and approved tools. The runtimes have no other source for them.
   * A rollback publishes an older version again under a new number, after checking its signature. It brings back the rules, but keeps the connectors that are published now: an old address, secret or tool approval must not return by accident. The draft stays as it is.
   * Kill-switches, tokens and clearing a taint take effect at once, without publishing.
   * The API reports whether the last policy or kill-switch has arrived in Redis (`delivered`), not just that it was saved.
   * A document is checked in full, including its conditions, when it is saved.
   * **Simulate:** `POST /api/v1/policy/simulate` says what the published policy and the draft each decide about a made-up call, with the evaluation that the runtimes use. It also shows what each one's Connector Profile reads from the arguments, and denies tools that are not approved. It ignores kill-switches and what the quotas have used up, but refuses a call that is larger than a whole quota. Nothing is changed or recorded, so a `viewer` may use it.

8. **Loading a tenant:** a runtime learns of a tenant from the first valid token, and only then reads its kill-switches and policy from Redis. A token without a valid signature never causes a lookup. The bundle holds the tenant's slug, so the runtime can check both names in the URL without Postgres.
   * *(// shortcut: runtimes poll only Redis, which `ztg-control` refills within seconds after a loss. `/internal/v1/bundles/*` does not exist yet, so if Redis stays down for longer than a lease, reads stop as well.)*

### 5.2 Delegation Tokens & `context_taint`
* **Agent Tokens:** Revocable, agent-scoped RFC 8693 Ed25519 JWTs locked to one `agent_id`. Default TTL is **30 days** (`2592000`s) for static MCP client configs (`claude mcp add`, n8n), configurable from **15m to 90d** per agent, with 1-click Rotate/Revoke and instant revocation checks on every call.
* **Token Claims:** `iss`, `aud` (`ztg-runtime`), `sub` (the console user who delegates), `act.sub` (the agent), `tid`, `jti` (the ID to revoke), `trigger`, `iat`, `exp`, and for a shared bot `human.sub` and `human.groups`. Only EdDSA is accepted, and the URL's tenant and agent must both match. Tokens over 8 KB are refused.
* **Token Records:** `agent_tokens` keeps each token's ID, name, trigger, person, creator and expiry, never the token. The API shows a new token once. To rotate one, mint a new token, switch the client over and revoke the old one.
* **Signed Trigger Claim:** `trigger` (`interactive` | `cron` | `webhook`) is stamped into the signed JWT at mint time—never accepted from self-reported headers or tool arguments.
* **Untrusted-Read Taint (30m Redis TTL):** Triggering an untrusted read sets a 30-minute taint key in Redis:
  * `single_owner` / `autonomous`: field `agent` of `ztg:{tid}:taint:agent:{agent_id}`
  * `shared_bot` (when `human_sub` is present): field `human:{human_sub}` of the same key (falling back to field `agent` if absent)
  * Each agent has one hash, with a field per person and an expiry per field, so clearing it needs no key scan.
  * If Redis fails or lost its data, the agent counts as tainted.
  * Operators can clear false-positive taint immediately via `/agents` in `ztg-control`.

### 5.3 Atomic Quota Settlement & Idempotency State Machine
Quotas execute atomically in Redis Lua (`RESERVED -> COMMITTED | RELEASED | IN_DOUBT`) using integer `Cents int64` (never `float64`).

* **Quota scope:** Pack and Agent Override caps are per agent (`ztg:{tid}:quota:agent:{agent_id}:{rule_id}`). Org Guardrail caps are shared by all of the tenant's agents (`ztg:{tid}:quota:org:{rule_id}`). A call that matches both reserves and releases both buckets in the same Lua call.
* **Key names:** the braces in `ztg:{tid}:` are part of the key, as in `ztg:{0190a000-...}:open`. They keep a tenant's keys on one Redis Cluster slot, which scripts need.
* **Two steps, reserve and send:** `Reserve` sets the budget aside. `Send` runs right before the call goes out and rechecks the kill-switch, the hold's expiry and identical calls. A call that was never sent can only be released; one that was sent and not settled is in doubt. The rolling window counts from the send, so a budget held for approval cannot age out.
* **Overdue calls:** a sweep releases calls that were never sent and moves unsettled sent ones to `IN_DOUBT`. It never touches calls already in doubt.
* **Largest amount:** 2^52 cents (45 trillion dollars) per call or cap, because Lua's numbers are exact only up to 2^53.
* **Currency:** each money cap names one currency; a call in any other currency is denied.

| Upstream Outcome | State Transition | Rationale |
| :--- | :--- | :--- |
| Policy / HITL deny, expiry, kill-switch, secret-fetch failure | `RESERVED -> RELEASED` | Stopped before dialing upstream. |
| Pre-dial DNS / TCP / TLS failure | `RESERVED -> RELEASED` | Upstream never received the request. |
| Definitive pre-execution HTTP rejection (`400`, `401`, `403`, `404`, `422`, `429` unless overridden by Connector Profile) or MCP JSON-RPC `-32600`, `-32601`, `-32602` | `RESERVED -> RELEASED` | Proven rejected prior to side effects. |
| Clean HTTP `2xx` **and** (for MCP) valid JSON-RPC `result` with `isError != true` | `RESERVED -> COMMITTED` | Confirmed execution. |
| **Everything else:** HTTP `408`, `409`, any `5xx`, read timeout, EOF/reset, JSON-RPC `-32603`/server errors, or **MCP HTTP `200` with `result.isError: true`** (unless its text matches `answer.refused` in the Connector Profile, which means `RESERVED -> RELEASED`) | `RESERVED -> IN_DOUBT` | Outcome is ambiguous; stays counted against the cap until reconciled or the quota window rolls over. |

* **Answers that need a closer look:** a Connector Profile can say what the answers to a write prove. With `answer.done`, a success counts only if the answer has the given values, such as `object: refund`. With `answer.held`, an HTTP rejection such as `approval_required` stays `IN_DOUBT`. Stripe needs both: it can hold an agent key's refund for its own approval, and its documentation says in one place that the refund then happens by itself, and in another that the agent has to repeat it.
* **Idempotency Keys:** Derived from the quota reservation (`ztg_res_<reservation_id>`), never from per-attempt `request_id`. When an agent retries an identical call matching `(tenant_id, agent_id, connector, tool_name, canonical_args_sha256)` against an active `IN_DOUBT` reservation within a **10-minute window** from its first send, ZTG reuses the same reservation and idempotency key and promotes `IN_DOUBT -> COMMITTED` on a clean `2xx`. Injection is declarative per Connector Profile (`header`, `body_field`, or `none`). A `DELETE` gets no body field, so it is never `retry_safe` that way. This reuse applies only when the profile says `retry_safe`: the vendor answers a repeated key with the first call's result (Stripe).
* **A Retry Never Releases:** the table above settles a first attempt. Once a reservation is `IN_DOUBT`, no response to a retry moves it to `RELEASED`, whether `4xx`, `422` or `5xx`, because the rejection may only mean that the first attempt went through. Only reconciliation can release it.
* **A Retry Needs Approval Too:** if the policy asks for approval by the time of the retry, only a call whose first attempt was approved may repeat. Any other is blocked with `IN_DOUBT_CONFLICT`, so that a rule published after the first attempt cannot be sidestepped.
* **Retries That Are Not Safe:** Without `retry_safe`, a second attempt could execute twice. That covers every `none` profile, and vendors that refuse a repeated key instead of returning the first result. There the key, if any, is a reconciliation handle: ZTG looks the call up by it and never sends it again. The same is true once a reservation is older than 10 minutes. In both cases ZTG blocks any call matching the same tuple against an active `IN_DOUBT` reservation until it is reconciled or its longest quota window expires, and for at least 24 hours. The windows include those of quotas that the policy gained while the call was waiting or in doubt. The agent gets `isError: true` with `status: "IN_DOUBT_CONFLICT"`, `retryable_with_modification: false`, and the original `reservation_id` and `audit_id`.
* **Identical Calls at the Same Time:** while a write is being sent, an identical one from the same agent is refused. Otherwise a crash halfway through the first could end in paying twice. Once the first is settled, the same call may be made again.
* **Durable Copy (`quota_reservations`, M2):** a Postgres table under `FORCE ROW LEVEL SECURITY` holds every reservation, so spend and `IN_DOUBT` calls survive a Redis loss. `ztg-runtime` never writes it: the `ztg:audit:stream` worker in `ztg-control` upserts it in the same transaction as the `audit_logs` row. Reconciliation moves `IN_DOUBT -> COMMITTED | RELEASED` by compare-and-set and queues the change for Redis in `outbox_events` in the same transaction. The API is `GET /api/v1/calls-in-doubt`, which shows the idempotency key to look for at the vendor, and `POST /api/v1/calls-in-doubt/{id}/reconcile`. Events may arrive late or out of order: a `COMMITTED` always wins, because it proves that the call happened, and nothing else changes a settled row.
  * *(// shortcut: the copy lags Redis by the unread part of the stream. If Redis loses its data, spend in that gap is missing from the restored totals; revisit if Redis runs without AOF.)*
* **An agent that hangs up:** a write that is on its way is not cut off, because its outcome would be in doubt. It runs to its own timeout and is settled. A write that has not been sent is released.
* **Giving up on a call:** a runtime may release a reservation only while the call is unsent. Another replica may have picked up the same approval and sent it.

### 5.4 Cross-Replica HITL Approval Flow
1. Runtime reserves the quota and opens a `PENDING` ticket (with the full approval TTL, e.g., 15–30m) in one Redis Lua script, queues an audit event from which `ztg-control` saves the ticket in Postgres, and subscribes to `ztg:{tid}:hitl:{ticket_id}` (+ 3s fallback poll on `ztg:{tid}:hitl_state:{ticket_id}`).
2. **~45s Synchronous Hold:** While waiting up to ~45 seconds, `ztg-runtime` emits periodic MCP `notifications/progress` heartbeats so responsive approvals complete inline.
3. **Async Ticket Fallback:** If 45s elapses (or the client disconnects), ZTG returns a structured `PENDING_APPROVAL` payload (`approval_id`, `expires_at`, `retry_after_seconds`) while keeping the ticket `PENDING` and the quota `RESERVED` until approval, explicit Deny, expiry, or Kill-Switch. An approval that comes after the agent has stopped waiting sends nothing by itself: it lets the next identical call through, once. If nobody makes that call before the ticket expires, the budget is given back.
4. **Single-Use Atomic Consumption:** When an operator clicks **Approve** in `ztg-control`, it signs a single-use Ed25519 permit bound to `args_sha256`. On inline resume or agent retry, ZTG matches `(tenant_id, agent_id, tool_name, canonical_args_sha256)` (or explicit `approval_id`), transitions `APPROVED -> CONSUMED` via atomic compare-and-set, **rechecks kill-switch and revocation**, then fetches the secret and dials upstream.
   * **Answers go through Postgres:** `ztg-control` saves the answer with a compare-and-set and queues it, with the permit, in `outbox_events` (topic `approval`). The runtime verifies the permit, so write access to Redis is not enough to approve a call. The first answer counts. The API is `GET /api/v1/approvals?view=pending|closed` and `POST /api/v1/approvals/{id}/decide`.
   * **Consumed on send:** the `Send` script (§5.3) refuses a call whose ticket is not `APPROVED`, and marks the ticket `CONSUMED` in the same step.
   * **Rules are checked again after the wait:** an approval does not override a kill-switch, a new `DENY` or a new cap.
   * **Same call again:** it joins the open request, with the same reservation. After a denial it stays denied until the request expires.

5. **What the agent sees:** every denial is a normal MCP result with `isError: true`, whose text and structured content are the same JSON: `status`, `audit_id`, `violations` and whether other arguments would help. A client that sends a progress token hears every 5 seconds that the call is running or waits for a person.
6. **Limits per tenant and runtime:** 200 calls at once (`TOO_MANY_CALLS`), of which 100 may wait for a person. Any more get `PENDING_APPROVAL` without a wait.

### 5.5 Degraded Mode & Audit Queue Failure Semantics
| Failure Scenario | Read-Only Tools | Mutating Writes & Financial Quotas |
| :--- | :--- | :--- |
| **Redis Unreachable** | Serve from RAM up to the signed Bundle Lease TTL (fallback HTTP poll to `ztg-control`) and fail closed once the lease expires. The agent is treated as tainted. A call-count limit does not block the read, which is logged as `degraded_rate_limit_untracked`. | **Fail Closed (`COORD_UNAVAILABLE`)**, including any read with a money cap. |
| **Redis Lost Its Data** (`ztg:{tid}:coord:ready` missing) | Keep enforcing the revocations held in RAM. On a cold boot, load them from `ztg-control`. | **Fail Closed (`COORD_UNINITIALIZED`).** |
| **Audit Queue (`XADD`) Failure** | Allow execution; emit loud structured error log (`audit_dropped`) + increment dropped-audit metric on runtime heartbeat. *(// shortcut: no fallback in-memory ring buffer yet)* | **Fail Closed (`AUDIT_UNAVAILABLE`).** |

* **Management plane:** `ztg-control` starts and serves the console while Redis is down. Changes wait in `outbox_events` and arrive once it is back.
* **Recovery marker:** every write and quota script first checks `EXISTS ztg:{tid}:coord:ready`, and settling a call checks it too. It is one key per tenant, not a global one, so no script mixes tenant and global keys.
* **Restore:** every 5 s, `ztg-control` looks for tenants without the marker, which are new or have lost their data. It restores each from Postgres and sets the marker last. A second marker that gets lost with the data makes sure that a restore cannot finish if Redis loses its data again halfway. What comes back:
  * the active policy, with a fresh lease;
  * kill-switches with their original change number, so that a runtime which remembers an older change accepts them;
  * spend that is still inside its quota window, and calls in doubt, which can then only be reconciled, not retried;
  * a taint for every agent that made a call in the last 30 minutes, because Postgres does not store taint.
  * Calls that were waiting for approval are released and their tickets expire, so the agent has to ask again.
* **Regular upkeep:** the same worker renews leases, sweeps overdue calls, and asks Redis about calls that Postgres has not seen the end of for over a minute. When an audit event proves that a call succeeded, `ztg-control` also settles it in Redis, in case the runtime could not.

* **A runtime that stops** ends waiting calls with `PENDING_APPROVAL`, so that the agent asks another replica, and lets writes that are on their way finish and be settled.

### 5.6 Multi-Tenancy, Security & Tamper-Evident Audit
* **Tenancy Model:** every row, key, token and bundle carries a tenant ID, even when there is only one tenant.
  * **Default (local login):** one tenant with the slug `default`, created by `ztg-control` on first startup (safe when several replicas start at once). The console does not mention tenants.
  * **Multi-tenant:** a different `ext.AuthProvider` maps each signed-in user's organization to a tenant. This is the default for any custom hooks: only `ext.Defaults()` sets `SingleTenant`, so a build that forgets to configure it keeps the safeguards below. No environment variable changes it. Tenants share the control plane, runtime plane, Postgres and Redis, and are isolated by the rules below.
* **Identity vs. Authority:** an `ext.AuthProvider` only answers who the user is and which organization they belong to. ZTG stores the role (`admin`, `approver`, `viewer`) and issues its own tenant and user IDs; the provider's IDs are kept only as links. Agent tokens and approvals never depend on the provider.
* **Roles in the API:** a `viewer` reads everything. An `approver` can also answer approvals, settle calls in doubt, and stop things: turn a kill-switch on or revoke a token. Only an `admin` can turn a kill-switch off again or change anything else. Every route names its role in one table, and a route without one refuses everybody.
* **Local Login (`internal/auth/login`):** the built-in provider, used when `ControlHooks.Auth` is nil. It works only with `SingleTenant`.
  * **First admin:** there is no default password. `ztg-control` prints a setup code while there is no user, and whoever enters it creates the first admin. The code is derived from `ZTG_MASTER_KEY` and the tenant ID, so every replica prints the same one and none is stored. It stops working once a user exists.
  * **Passwords:** bcrypt (cost 12), 12 characters to 72 bytes. bcrypt ignores anything longer, so longer passwords are refused.
  * **Limit on tries:** 10 per email in 15 minutes, counted in Postgres before the password is checked, so parallel tries cannot slip through. Unknown emails are treated the same. A lock does not end existing sessions, but anyone who knows an admin's email can keep them from signing in.
  * **Sessions:** a random token in an `HttpOnly`, `SameSite=Lax` cookie (`Secure` and `__Host-` over https), of which only the SHA-256 is stored. A session ends after 12 hours, on sign-out, or when the password changes elsewhere. The user and role are read again for every request.
  * **Console:** the browser only talks to the console (`apps/web`), whose `proxy.ts` forwards `/api/v1/*` to `ZTG_CONTROL_URL`, so the cookie belongs to the console's address. It never decides who is signed in: every page asks `ztg-control`.
  * **Lost password:** `ztg-ctl reset-password <email>`, run on the server, sets a random password, ends the user's sessions and clears a lock.
  * **Without the console:** `ztg-ctl mint-token <agent>` prints a new agent token and nothing else on stdout, so that a script can use it. It follows the same rules as the API and is listed and revocable like any other token, with `ztg-ctl` as its creator. `ztg-ctl simulate <agent> <connector> <tool>` answers like `POST /api/v1/policy/simulate`. Both need `ztg-control`'s settings: whoever has the master key can sign tokens anyway.
  * **Other sites:** for every route, `http.CrossOriginProtection` refuses requests that change something and come from another origin than the public URL.
* **Shared-Deployment Safeguards:** in multi-tenant mode, `ztg-control` and `ztg-runtime` refuse to start if `LocalEnvResolver` or `ALLOW_PRIVATE_UPSTREAMS=true` is enabled. Otherwise a tenant could read the server's own secrets or reach its private network. Each runtime also caps every tenant's concurrent calls and held approvals, so one tenant cannot starve the others.
* **PostgreSQL 18 RLS:** Every tenant-scoped table enforces `FORCE ROW LEVEL SECURITY` using `current_setting('app.current_tenant_id', true)::uuid`. Every DB transaction runs `SET LOCAL app.current_tenant_id = $1` under the non-superuser role `ztg_app` (safe with PgBouncer transaction pooling).
* **Cross-Tenant Database Access (only two exceptions):**
  * `ztg_outbox_relay`, a non-superuser role with `SELECT` and `UPDATE (published_at)` on `outbox_events` only, through an RLS policy scoped to that role and table. `ztg-control` also learns from it which tenants exist, by the events they have published.
  * Pre-login tenant lookup, one `SECURITY DEFINER` function that returns only `(tenant_id, slug, status)`. Its owner is a non-superuser role, it sets `search_path = pg_catalog, public`, and only `ztg_app` can execute it. Because `FORCE ROW LEVEL SECURITY` also applies to the owner, the owner needs its own read policy on `tenants`. The body uses schema-qualified table names, so a temporary table cannot shadow `tenants`.
* **Redis Key Scoping:** All state keys are strictly `ztg:{tid}:...`. Only these global bus keys may omit the tenant prefix: `ztg:events:policy`, `ztg:events:killswitch`, `ztg:audit:stream`, `ztg:runtime:nodes`, `ztg:versions:all`. Every shared-stream entry must carry a validated `tid` UUID; producers refuse to write, and consumers refuse to process, an entry without one.
* **Zero-Storage Secrets:** `SecretResolver` returns `[]byte` (never `string`), injected at dispatch and wiped via `defer clear(buf)`. Modes: `AWSSecretsManagerResolver` (`sts:AssumeRole` + unique tenant `ExternalId`), `LocalEnvResolver` (Docker OSS, only variables starting with `ZTG_SECRET_`), and `MockSandboxResolver` (instant 60s trials).
* **Other Vaults:** `contracts.SecretRef` has the same shape for every provider: a name, settings that only this provider knows (for AWS the role), and the tenant's external ID. Each provider in `internal/secrets` checks its own pointers, fetches, and forgets its logins; nothing else tells them apart. The database accepts only providers that it has a rule for, so a pasted key is refused there as well. The package comment lists the five steps to add one.
* **ZTG's Own AWS Login:** it may only take on the roles of connectors. It comes from the usual places of the AWS SDK. The compose file passes it on under another name (`ZTG_AWS_*`), so that a login from the operator's shell never gets in by accident. `deploy/AWS.md` sets everything up.
* **AWS Credential Caching:** temporary STS credentials (`DurationSeconds = 900`) stay in RAM, keyed by `(tenant_id, role_arn, external_id)`, and are evicted when the connector changes or is deleted, or on a kill-switch. `GetSecretValue` is never cached. The AWS SDK returns the secret as a Go string, which cannot be wiped reliably, so the `[]byte` copy is cleared but a trace may stay in memory until garbage collection.
* **Signing Keys:** four Ed25519 keys are derived from one `ZTG_MASTER_KEY` (32 random bytes in base64) with HKDF-SHA256 (`crypto/hkdf`), using the labels `authreins-ztg-v1-{jwt,policy,hitl,audit}`. Each signature names its key with a `kid` derived from the public key. `ztg-runtime` receives only the JWT, policy and HITL public keys, never the master key. They come from `ztg-ctl public-keys` as `ZTG_RUNTIME_KEYS`, and a runtime refuses to start if it finds `ZTG_MASTER_KEY`.
* **SSRF Protection:** Custom `net.Dialer` Control hook allows only public addresses. It blocks loopback, link-local, RFC1918, ULA, carrier-grade NAT and other special ranges, also when they are wrapped in IPv6, unless `ALLOW_PRIVATE_UPSTREAMS=true` (local Docker dev). It checks the address that is dialed, so a DNS name that changes cannot get around it. Upstreams must use `https://` unless private ones are allowed, redirects are not followed, and proxy settings from the environment are ignored.
* **Audit Chain:** `internal/audit` strips secrets/PII (secret-named fields and labels, known key formats, JWTs, private keys, URL passwords, emails, phone and card numbers) before `XADD ztg:audit:stream`. It cannot recognize an unlabeled secret in an unknown format. `ztg-control` consumes via `XREADGROUP` (with `XAUTOCLAIM`), computes per-tenant `row_hash = sha256(prev_hash || canonical_json)`, stores the exact hashed bytes, writes to monthly range-partitioned `audit_logs`, and exposes verification via `GET /api/v1/audit/verify` and `ztg-ctl verify-audit`. An event that cannot be saved stays in the stream and is tried again every minute. An `ext.AuditSink` gets a copy after an event is saved, and its failures do not affect the audit log.
* **Decisions in the Audit Chain:** an answer to an approval and the settlement of a call in doubt each add an event, in the same transaction, with the user's ID in `decided_by`. Only `ztg-control` can write that field: the audit worker refuses any event from Redis that has it. Published policies and kill-switches name their user in ordinary tables, not in the signed chain.
* **Live Stream:** `GET /api/v1/stream/live` sends every new row of the audit chain, from all runtimes, as a server-sent event. `ztg-control` reads the rows from Postgres twice a second, so the console never shows an event that is not on record, and needs no Redis for it. The event ID is the row's sequence number, which has no gaps: a browser that reconnects sends `Last-Event-ID` and misses nothing, or gets the newest 500 after a long absence. To load a page first, open the stream with `?after=<seq>`.
  * Every 15 seconds the stream checks that the user is still signed in, and ends if not. It also ends when `ztg-control` stops, so the browser moves on to another replica.
  * `GET /api/v1/stream/logs` works in the same way for what the runtimes have logged about a tenant's calls, such as a connector that cannot be reached. Without `Last-Event-ID` or `?after=` it starts with the newest 500 lines. The IDs are those of the Redis stream and can have gaps.
  * A browser reconnects by itself only after a stream has ended, not after an error status such as `503`. The console must then try again itself.
* **Runtime Logs:** every runtime writes its log to stderr as before, and copies each line from level `INFO` up for the console, with secrets and personal data redacted like audit arguments, values cut to 500 bytes, and without the addresses of the gateway's own servers.
  * A line about a tenant goes to `ztg:{tid}:runtime:logs`, which keeps about 1000 lines for up to 24 hours. A line without a tenant is about the runtime itself or an agent whose token was refused. The last 20 of those travel with the heartbeat, and `GET /api/v1/runtimes` shows them only if there is a single tenant. Requests without a valid token therefore cannot push lines out of a tenant's log.
  * Logs are no evidence, unlike the audit log. Calls never wait for them: while Redis is down, a runtime holds back 1000 lines and drops the rest, and then logs how many.
* **Audit Signatures:** each row's `row_sig` is an Ed25519 signature over `tenant_id || seq || row_hash` in fixed-width binary (16 + 8 big-endian + 32 bytes), using a key kept outside Postgres. Someone with full database access therefore cannot rewrite history undetected.
  * **Known limit:** signatures do not reveal a rollback to an older state. Verification does notice missing or extra rows as long as `audit_heads` is untouched, but somebody who changes that table too can cut rows off the end. Detecting this needs a copy of the last sequence number and hash outside Postgres; both are in the output of `verify-audit`. Rows signed under an earlier `ZTG_MASTER_KEY` fail verification.

---

## 6. Tech Stack & Version Pins
* **Backend:** Go 1.27+, `github.com/go-chi/chi/v5` (`>= v5.5.0`) + `net/http`, `github.com/modelcontextprotocol/go-sdk` (`>= v1.9.1`, stateless `2026-07-28` Streamable HTTP), `cel.dev/cel-go/cel`, `go.yaml.in/yaml/v3` (`KnownFields(true)`), `github.com/jackc/pgx/v5` + `sqlc`, `github.com/redis/go-redis/v9`, `crypto/ed25519` + `github.com/golang-jwt/jwt/v5`.
* **Infrastructure:** PostgreSQL 18, Redis 8.
* **Console (`apps/web`):** Next.js 16 (App Router), TypeScript strict, Tailwind CSS v4, shadcn/ui, SSE live client (`GET /api/v1/stream/live`), local login with every session verified inside `ztg-control`.

---

## 7. Explicitly Out of Scope for MVP (Do Not Build)
* Heavy IAM / RBAC role hierarchies, custom org roles, or Okta/SAML SCIM sync (keep Console roles fixed to `admin`, `approver`, `viewer`).
* AI/LLM-assisted natural-language rule authoring or explanations (use Starter Packs + visual forms + deterministic AST summaries).
* Automatic OAuth 2.1 token refresh (first in line after the MVP, for APIs such as QuickBooks: the refresh token stays in the customer's vault) / DPoP proof-of-possession / SPIFFE mTLS (use revocable 30d agent-scoped JWTs in MVP).
* Terraform provider (`terraform-provider-ztg`) or GitOps PR bots.
* Bidirectional interactive Slack/Teams approval bots (outbound webhook link to `/approvals` UI only).
* GCP Secret Manager / HashiCorp Vault / Azure Key Vault / Infisical adapters. The pointers and interfaces are ready for them (§5.6, Other Vaults).
* Anything that belongs in the private repo, or multi-region Redis HA.
