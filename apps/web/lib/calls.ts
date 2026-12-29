import type { AuditRow } from "@/lib/types";

export type Tone = "ok" | "wait" | "no" | "plain";

/** Writes an amount as people do: "$250.00", or "250.00 EUR". Without a currency it is USD, which is how policies count. */
export function money(cents: number, currency = "USD"): string {
  const number = (cents / 100).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  return !currency || currency.toUpperCase() === "USD" ? `$${number}` : `${number} ${currency.toUpperCase()}`;
}

/** Names a call. Stripe's MCP server has one tool for every write, so there the operation says more. */
export function callName(tool: string, args: unknown): string {
  const operation = typeof args === "object" && args !== null && "stripe_api_operation_id" in args ? args.stripe_api_operation_id : undefined;
  if (tool === "create_refund" || operation === "PostRefunds") return "Refund";
  return typeof operation === "string" ? operation : tool;
}

export function callTitle(call: { tool: string; redacted_args?: unknown; amount_cents?: number; currency?: string }): string {
  const name = callName(call.tool, call.redacted_args);
  return call.amount_cents === undefined ? name : `${name} ${money(call.amount_cents, call.currency)}`;
}

/** What one row of the audit log says about its call. */
export function outcome({ event, decided_by }: AuditRow): { label: string; tone: Tone } {
  const { reservation, approval, decision, mode } = event;
  if (decided_by) {
    if (reservation?.state === "COMMITTED") return { label: "Settled: it went through", tone: "ok" };
    if (reservation?.state === "RELEASED" && !approval) return { label: "Settled: it never happened", tone: "plain" };
    return decision === "ALLOW" ? { label: "Approved", tone: "ok" } : { label: "Denied by a person", tone: "no" };
  }
  if (reservation?.state === "IN_DOUBT") return { label: "No clear answer", tone: "wait" };
  if (mode === "SHADOW" && decision !== "ALLOW") return { label: decision === "DENY" ? "Would be denied" : "Would be held", tone: "wait" };
  if (approval?.state === "EXPIRED") return { label: "Nobody answered", tone: "no" };
  if (decision === "DENY") return { label: "Denied", tone: "no" };
  // The decision stays REQUIRE_APPROVAL after somebody approved the call and it was sent.
  if (reservation?.state === "COMMITTED") return { label: "Done", tone: "ok" };
  if (reservation?.state === "RELEASED") return { label: reservation.sent_at ? "Refused by the vendor" : "Not sent", tone: "plain" };
  if (approval?.state === "CONSUMED") return { label: "Approved, sending", tone: "ok" };
  if (decision === "REQUIRE_APPROVAL") return { label: "Held for approval", tone: "wait" };
  return { label: "Allowed", tone: "ok" };
}

/** One call with all its rows of the audit log, newest first. */
export type LiveCall = { key: number; rows: [AuditRow, ...AuditRow[]] };

/** Puts the rows of each call together. They share the id of its reservation or of its approval. */
export function groupCalls(rows: AuditRow[]): LiveCall[] {
  const calls: LiveCall[] = [];
  const byID = new Map<string, LiveCall>();
  for (const row of rows) {
    const ids = [row.event.reservation?.id, row.event.approval?.id].filter((id) => id !== undefined);
    let call = ids.map((id) => byID.get(id)).find((c) => c !== undefined);
    if (call) {
      call.rows.push(row);
      call.key = row.seq; // the oldest row, which stays the same while newer ones come in
    } else {
      call = { key: row.seq, rows: [row] };
      calls.push(call);
    }
    for (const id of ids) byID.set(id, call);
  }
  return calls;
}

/** The name and amount of a call, from whichever of its rows has the amount. */
export function liveTitle({ rows }: LiveCall): string {
  const { event } = rows.find((r) => r.event.reservation?.amount_cents !== undefined) ?? rows[0];
  return callTitle({ ...event, amount_cents: event.reservation?.amount_cents, currency: event.reservation?.currency });
}

/** Parses one SSE audit event payload without throwing on malformed input. */
export function parseAuditEvent(raw: string): AuditRow | null {
  try {
    const value = JSON.parse(raw) as Partial<AuditRow> | null;
    if (!value || typeof value !== "object" || typeof value.seq !== "number" || !value.event || typeof value.event !== "object") {
      return null;
    }
    return value as AuditRow;
  } catch {
    return null;
  }
}

/** Builds the /audit link for "Newest" while preserving active agent/decision filters. */
export function newestAuditHref(current: URLSearchParams): string {
  const next = new URLSearchParams(current);
  next.delete("before");
  const qs = next.toString();
  return qs ? `/audit?${qs}` : "/audit";
}
