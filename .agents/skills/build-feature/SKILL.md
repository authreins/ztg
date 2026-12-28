---
name: build-feature
description: Structured engineering workflow (Brainstorm -> Plan -> TDD -> Systematic Debug -> Verify) combined with Ponytail minimalism. Use for multi-file features, API/schema changes, refactors, or stubborn bugs. Do not use for trivial one-file edits.
---

# Structured Feature & Debugging Workflow

Follow these phases in order. Do not skip gates or defer tests to "later."

## Phase 1 — Clarify & Design Lock (Before Any Code)
1. Read `docs/ARCHITECTURE.md` and `docs/MVP_PLAN.md` (plus relevant existing files) so the design stays aligned with AuthReins ZTG's split-plane invariants and 3-Object Policy Model.
2. Ask brief, targeted questions to expose missing edge cases (fail-closed behavior, degraded Redis/upstream failure modes, RLS/tenant scoping, backwards compatibility).
3. Present a concise design summary (5–10 bullets): scope, contracts/schemas touched, and what is explicitly **out of scope** per the Reuse Ladder.
4. Wait for user approval before writing implementation code.

## Phase 2 — Bite-Sized Execution Plan
Break the approved design into sequential tasks where each task specifies:
- Exact files to touch (fewest files possible)
- Exact test or command that proves the step works
- Any Ponytail simplification applied (stdlib/existing helper reused instead of new code)

## Phase 3 — Surgical TDD Loop (RED -> GREEN -> REFACTOR)
For each task:
1. **RED:** Write the smallest failing test covering the requirement or bug reproduction (table-driven `t.Run` tests; injected `func() time.Time` clocks instead of `time.Sleep`). Run it and confirm it fails for the expected reason.
2. **GREEN:** Write the minimum code needed to pass—no speculative abstractions or extra options. Run tests and confirm green.
3. **REFACTOR:** Remove duplication or dead code introduced during GREEN while keeping the diff strictly surgical. Re-run tests.

## Phase 4 — Systematic Debugging (When Fixing Bugs or Failures)
Do not guess-and-patch:
1. Reproduce deterministically with a failing test or command.
2. Trace backward to the root cause and inspect all callers.
3. Verify the hypothesis before editing; fix once at the root cause with a regression test.

## Phase 5 — Evidence-Based Verification & Review
Before declaring completion:
1. Run `GOWORK=off make check` (full Go vet, `golangci-lint` v2, `go test -race -count=1 ./...`, and `apps/web` checks if touched).
2. Self-review the full `git diff` against four checks:
   - Matches the approved plan with zero unrelated edits?
   - Any new abstraction that can be inlined or replaced by stdlib/existing code?
   - All security boundaries intact (default-deny, RLS `SET LOCAL`, no Postgres in runtime, no raw secrets logged/persisted, `clear([]byte)` on secret buffers, zero unjustified `//nolint`)?
   - Update `docs/MVP_PLAN.md` checkboxes if a milestone completed.
3. Report results with fresh command evidence plus the 2-line **Skipped / Risk** sign-off.