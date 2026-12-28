# policy

Compiles three objects into one policy bundle: Org Guardrails, Policy Packs and Agent Connections. An Org `DENY` always wins, and an agent override can only narrow what its packs allow.

Rules fall into five categories: `access_surface`, `parameter_guard`, `velocity_quota`, `hitl_escalation` and `context_taint`. `ALLOW`, `DENY` and `REQUIRE_APPROVAL` are effects that any category can use.

## Writing a policy

```yaml
version: 1
name: support-refunds        # packs only
connector: stripe            # default for the rules below; a rule can set its own
rules:
  - id: small-refunds
    category: access_surface
    effect: ALLOW
    tools: [create_refund]   # exact names, or "*" alone for every tool
    when: call.amount_cents <= 5000
  - id: medium-refunds
    category: hitl_escalation
    effect: REQUIRE_APPROVAL
    tools: [create_refund]
    when: call.amount_cents > 5000 && call.amount_cents <= 50000
quotas:
  - id: daily-refunds
    tools: [create_refund]
    window: 24h
    max_cents: 50000
    currency: USD
```

Conditions are CEL and can use:

- `args`: the tool's own arguments
- `call`: attributes from the [Connector Profile](../../packs/README.md) (`action_class`, `amount_cents`, `currency`, `symbol`, `order_type`, `country_prefix`)
- `trigger`: `"interactive"`, `"cron"` or `"webhook"`
- `tainted`: whether the agent recently read untrusted content

If a condition reads a field that the call doesn't have, the call is denied. Check optional fields first with `has(args.field)`.

Guardrails and overrides use the same format without `name` and the top-level `connector`. They can add denies, approvals and quotas, but never `ALLOW`. To lower a cap, add a smaller quota: every matching quota applies.
