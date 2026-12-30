import assert from "node:assert/strict";
import test from "node:test";
import { forwardAuthHeaders, readSetupRequired, send } from "./api.js";
import { callTitle, groupCalls, money, newestAuditHref, outcome, parseAuditEvent } from "./calls.js";
import type { AuditRow } from "./types.js";
import { keyPlace, vaults } from "./vaults.js";

function makeRow(overrides: Omit<Partial<AuditRow>, "event"> & { event?: Partial<AuditRow["event"]> } = {}): AuditRow {
  return {
    seq: overrides.seq ?? 1,
    hash: overrides.hash ?? "abc",
    agent: overrides.agent ?? "claude-code",
    decided_by: overrides.decided_by,
    event: {
      id: "evt-1",
      trigger: "interactive",
      occurred_at: "2026-12-29T12:00:00Z",
      connector: "stripe",
      tool: "create_refund",
      decision: "ALLOW",
      mode: "ENFORCE",
      policy_version: 1,
      ...overrides.event,
    },
  };
}

test("send reports non-JSON HTTP errors with HTTP_<status> instead of UNREACHABLE", async () => {
  const originalFetch = globalThis.fetch;
  try {
    globalThis.fetch = async () => new Response("<html>502 Bad Gateway</html>", { status: 502, headers: { "Content-Type": "text/html" } });
    const res = await send("GET", "agents");
    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.equal(res.error.code, "HTTP_502");
      assert.match(res.error.message, /HTTP 502/);
    }

    globalThis.fetch = async () => {
      throw new TypeError("fetch failed");
    };
    const netErr = await send("GET", "agents");
    assert.equal(netErr.ok, false);
    if (!netErr.ok) assert.equal(netErr.error.code, "UNREACHABLE");

    globalThis.fetch = async () => new Response(JSON.stringify({ error: { code: "FORBIDDEN", message: "Admin only" } }), { status: 403 });
    const apiErr = await send("POST", "packs", {});
    assert.equal(apiErr.ok, false);
    if (!apiErr.ok) {
      assert.equal(apiErr.error.code, "FORBIDDEN");
      assert.equal(apiErr.error.message, "Admin only");
    }

    globalThis.fetch = async () => new Response(null, { status: 204 });
    const noContent = await send("DELETE", "packs/test");
    assert.deepEqual(noContent, { ok: true, data: null });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("readSetupRequired returns false on 404 for non-local AuthProvider", async () => {
  const res404 = {
    status: 404,
    ok: false,
    url: "http://127.0.0.1:8080/api/v1/auth/setup",
    json: async () => ({}),
  };
  assert.equal(await readSetupRequired(res404), false);

  const resTrue = {
    status: 200,
    ok: true,
    url: "http://127.0.0.1:8080/api/v1/auth/setup",
    json: async () => ({ required: true }),
  };
  assert.equal(await readSetupRequired(resTrue), true);

  const res500 = {
    status: 500,
    ok: false,
    url: "http://127.0.0.1:8080/api/v1/auth/setup",
    json: async () => ({}),
  };
  await assert.rejects(() => readSetupRequired(res500), /answered 500/);
});

test("newestAuditHref drops only before and preserves active filters", () => {
  const withFilters = new URLSearchParams("agent=claude-code&decision=DENY&before=42");
  assert.equal(newestAuditHref(withFilters), "/audit?agent=claude-code&decision=DENY");

  const onlyBefore = new URLSearchParams("before=42");
  assert.equal(newestAuditHref(onlyBefore), "/audit");

  // Does not mutate input URLSearchParams.
  assert.equal(withFilters.get("before"), "42");
});

test("parseAuditEvent safely ignores malformed SSE payloads", () => {
  assert.equal(parseAuditEvent("{broken json"), null);
  assert.equal(parseAuditEvent("null"), null);
  assert.equal(parseAuditEvent(JSON.stringify({ seq: "bad" })), null);

  const row = makeRow({ seq: 99 });
  const parsed = parseAuditEvent(JSON.stringify(row));
  assert.equal(parsed?.seq, 99);
  assert.equal(parsed?.agent, "claude-code");
});

test("calls helpers format money, titles, outcomes, and group rows", () => {
  assert.equal(money(25000), "$250.00");
  assert.equal(money(500, "eur"), "5.00 EUR");
  assert.equal(callTitle({ tool: "stripe_api_write", redacted_args: { stripe_api_operation_id: "PostRefunds" }, amount_cents: 7500 }), "Refund $75.00");

  assert.deepEqual(outcome(makeRow({ event: { decision: "DENY", mode: "SHADOW" } })), { label: "Would be denied", tone: "wait" });
  assert.deepEqual(outcome(makeRow({ event: { reservation: { id: "r1", state: "IN_DOUBT" } } })), { label: "No clear answer", tone: "wait" });
  assert.deepEqual(outcome(makeRow({ decided_by: "admin@example.com", event: { reservation: { id: "r1", state: "RELEASED" } } })), {
    label: "Settled: it never happened",
    tone: "plain",
  });

  const grouped = groupCalls([
    makeRow({ seq: 11, event: { reservation: { id: "res-1", state: "COMMITTED", amount_cents: 4200 } } }),
    makeRow({ seq: 10, event: { reservation: { id: "res-1", state: "RESERVED", amount_cents: 4200 } } }),
  ]);
  assert.equal(grouped.length, 1);
  assert.equal(grouped[0]?.key, 10);
  assert.equal(grouped[0]?.rows.length, 2);
});

test("vault validators reject pasted raw keys and describe mock_sandbox cleanly", () => {
  assert.equal(vaults.aws_secrets_manager.isName.test("arn:aws:secretsmanager:us-east-1:123456789012:secret:stripe-AbCdEf"), true);
  assert.equal(vaults.aws_secrets_manager.isName.test("sk_test_1234567890"), false);

  assert.equal(vaults.local_env.isName.test("ZTG_SECRET_STRIPE"), true);
  assert.equal(vaults.local_env.isName.test("sk_live_secret"), false);
  assert.equal(vaults.local_env.isName.test("STRIPE_KEY"), false);

  assert.equal(keyPlace({ provider: "mock_sandbox" }), "Sandbox key");
  assert.equal(keyPlace({ provider: "local_env", name: "ZTG_SECRET_STRIPE" }), "Server variable ZTG_SECRET_STRIPE");
});

test("forwardAuthHeaders forwards cookie and authorization only", () => {
  const incoming = new Headers({
    cookie: "ztg_session=abc",
    authorization: "Bearer jwt-123",
    "x-unrelated": "drop-me",
  });
  assert.deepEqual(forwardAuthHeaders(incoming), {
    cookie: "ztg_session=abc",
    authorization: "Bearer jwt-123",
  });
  assert.deepEqual(forwardAuthHeaders(new Headers()), {});
});
