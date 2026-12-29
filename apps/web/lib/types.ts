// The answers of ztg-control. Its Go code in pkg/app/control is the reference.

export type Role = "viewer" | "approver" | "admin";
export type User = { id: string; email: string; role: Role };

export type Secret = { provider: "aws_secrets_manager" | "local_env" | "mock_sandbox"; name?: string; settings?: Record<string, string> };
export type ToolState = "quarantined" | "approved" | "changed" | "missing";
export type Connector = {
  slug: string;
  kind: "mcp" | "openapi";
  base_url: string;
  profile?: string;
  secret: Secret;
  tools: Partial<Record<ToolState, number>>;
};
export type Definition = { sha256: string; definition: { description?: string; [key: string]: unknown } };
export type Tool = {
  name: string;
  state: ToolState;
  offered?: Definition;
  approved?: Definition & { by: string; at: string };
  known: boolean;
  action_class: string;
  untrusted: boolean;
};
export type ConnectorDetail = Connector & { tool_list: Tool[] };
export type Connectors = { connectors: Connector[]; external_id: string };
export type Profile = { name: string; kind: Connector["kind"]; built_in: boolean };

export type CallerMode = "single_owner" | "shared_bot" | "autonomous";
export type Mode = "ENFORCE" | "SHADOW";
export type Agent = {
  id: string;
  slug: string;
  name: string;
  caller_mode: CallerMode;
  mode: Mode;
  max_token_ttl_seconds: number;
  packs: string[];
  overrides_yaml: string;
  stopped: boolean;
};
export type AgentDetail = Agent & { mcp_url: string; tainted: boolean | null };
export type Trigger = "interactive" | "cron" | "webhook";
export type Token = { id: string; name: string; trigger: Trigger; human_sub?: string; created_by: string; created_at: string; expires_at: string; revoked: boolean };

export type Pack = { name: string; source_yaml: string; template?: string; edited: boolean; update_available: boolean; agents: string[]; updated_at: string };
export type Template = { name: string; connector: string; source_yaml: string };
export type Summary = { mode: Mode; allowed: string[] | null; needs_approval: string[] | null; blocked: string[] | null; limits: string[] | null };
export type PublishedConnector = { slug: string; base_url: string; secret: Secret; profile_yaml?: string; tools: { name: string; sha256: string }[] | null };
export type Version = { version: number; published_at: string; published_by: string; restores?: number };
export type Policy = {
  active: Version | null;
  delivered: boolean;
  draft_sha256: string;
  changed: boolean;
  problem?: string;
  agents: { id: string; slug: string; published: Summary | null; draft: Summary | null }[];
  connectors: { slug: string; published: PublishedConnector | null; draft: PublishedConnector | null }[];
};
export type Decision = "ALLOW" | "DENY" | "REQUIRE_APPROVAL";
export type Simulation = {
  decision: Decision;
  mode: Mode;
  deny_status?: string;
  violations: { rule_id?: string; field?: string; message: string }[] | null;
  rule_ids: string[] | null;
};
export type Simulated = { published: Simulation | null; draft: Simulation | null; problem?: string };

export type KillSwitch = { scope: "tenant" | "agent" | "token"; agent?: string; reason: string; since: string; by: string; delivered: boolean };

export type Call = {
  agent: string;
  connector: string;
  tool: string;
  redacted_args?: unknown;
  write: boolean;
  amount_cents?: number;
  currency?: string;
  human?: string;
  trigger: Trigger;
  rule_ids: string[] | null;
  policy_version: number;
};
export type ApprovalState = "PENDING" | "APPROVED" | "DENIED" | "CONSUMED" | "EXPIRED";
export type Approval = Call & { id: string; status: ApprovalState; requested_at: string; expires_at: string; decided_by?: string; decided_at?: string };
export type CallInDoubt = Call & { id: string; idempotency_key: string; sent_at?: string };

export type AuditRow = {
  seq: number;
  hash: string;
  agent: string;
  decided_by?: string;
  event: {
    id: string;
    human_sub?: string;
    trigger: Trigger;
    connector?: string;
    tool: string;
    redacted_args?: unknown;
    decision: Decision;
    mode: Mode;
    deny_status?: string;
    rule_ids?: string[];
    policy_version: number;
    occurred_at: string;
    reservation?: { id: string; state: "RESERVED" | "COMMITTED" | "RELEASED" | "IN_DOUBT"; amount_cents?: number; currency?: string; sent_at?: string };
    approval?: { id: string; state: ApprovalState; expires_at: string };
  };
};
