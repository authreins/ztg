# policy

Compiles three objects into one policy bundle: Org Guardrails, Policy Packs and Agent Connections. An Org `DENY` always wins, and an agent override can only narrow what its packs allow.

Rules fall into five categories: `access_surface`, `parameter_guard`, `velocity_quota`, `hitl_escalation` and `context_taint`. `ALLOW`, `DENY` and `REQUIRE_APPROVAL` are effects that any category can use.
