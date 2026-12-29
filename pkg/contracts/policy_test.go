package contracts

import (
	"encoding"
	"encoding/json"
	"testing"
)

func TestZeroValuesFailClosed(t *testing.T) {
	var (
		effect Effect
		mode   Mode
		scope  QuotaScope
	)
	if effect != EffectDeny {
		t.Errorf("zero Effect = %v, want DENY", effect)
	}
	if mode != ModeEnforce {
		t.Errorf("zero Mode = %v, want ENFORCE", mode)
	}
	if scope != QuotaScopeOrg {
		t.Errorf("zero QuotaScope = %v, want the shared org scope", scope)
	}

	var rule Rule
	if err := json.Unmarshal([]byte(`{"id":"r1"}`), &rule); err != nil {
		t.Fatal(err)
	}
	if rule.Effect != EffectDeny {
		t.Errorf("rule without an effect decoded to %v, want DENY", rule.Effect)
	}
}

// Lower effects are stricter, so the strictest of several matches is their minimum.
func TestEffectOrder(t *testing.T) {
	if got := min(EffectAllow, EffectRequireApproval, EffectDeny); got != EffectDeny {
		t.Errorf("strictest = %v, want DENY", got)
	}
	if got := min(EffectAllow, EffectRequireApproval); got != EffectRequireApproval {
		t.Errorf("strictest = %v, want REQUIRE_APPROVAL", got)
	}
}

func TestEnumText(t *testing.T) {
	tests := []struct {
		text string
		val  encoding.TextMarshaler
		dst  encoding.TextUnmarshaler
	}{
		{"DENY", EffectDeny, new(Effect)},
		{"REQUIRE_APPROVAL", EffectRequireApproval, new(Effect)},
		{"ALLOW", EffectAllow, new(Effect)},
		{"ENFORCE", ModeEnforce, new(Mode)},
		{"SHADOW", ModeShadow, new(Mode)},
		{"org", QuotaScopeOrg, new(QuotaScope)},
		{"agent", QuotaScopeAgent, new(QuotaScope)},
		{"access_surface", CategoryAccessSurface, new(Category)},
		{"parameter_guard", CategoryParameterGuard, new(Category)},
		{"velocity_quota", CategoryVelocityQuota, new(Category)},
		{"hitl_escalation", CategoryHITLEscalation, new(Category)},
		{"context_taint", CategoryContextTaint, new(Category)},
		{"aws_secrets_manager", SecretAWS, new(SecretProvider)},
		{"local_env", SecretLocalEnv, new(SecretProvider)},
		{"mock_sandbox", SecretSandbox, new(SecretProvider)},
		{"single_owner", CallerSingleOwner, new(CallerMode)},
		{"shared_bot", CallerSharedBot, new(CallerMode)},
		{"autonomous", CallerAutonomous, new(CallerMode)},
		{"interactive", TriggerInteractive, new(Trigger)},
		{"cron", TriggerCron, new(Trigger)},
		{"webhook", TriggerWebhook, new(Trigger)},
		{"RESERVED", StateReserved, new(ReservationState)},
		{"COMMITTED", StateCommitted, new(ReservationState)},
		{"RELEASED", StateReleased, new(ReservationState)},
		{"IN_DOUBT", StateInDoubt, new(ReservationState)},
		{"viewer", RoleViewer, new(Role)},
		{"approver", RoleApprover, new(Role)},
		{"admin", RoleAdmin, new(Role)},
		{"PENDING", ApprovalPending, new(ApprovalState)},
		{"APPROVED", ApprovalApproved, new(ApprovalState)},
		{"DENIED", ApprovalDenied, new(ApprovalState)},
		{"CONSUMED", ApprovalConsumed, new(ApprovalState)},
		{"EXPIRED", ApprovalExpired, new(ApprovalState)},
	}
	for _, tt := range tests {
		t.Run(tt.text, func(t *testing.T) {
			got, err := tt.val.MarshalText()
			if err != nil || string(got) != tt.text {
				t.Fatalf("MarshalText() = %q, %v; want %q", got, err, tt.text)
			}
			if err := tt.dst.UnmarshalText([]byte(tt.text)); err != nil {
				t.Fatalf("UnmarshalText(%q) = %v", tt.text, err)
			}
			if back, _ := tt.dst.(encoding.TextMarshaler).MarshalText(); string(back) != tt.text {
				t.Errorf("round trip = %q, want %q", back, tt.text)
			}
			for _, bad := range []string{"", "nope", tt.text + " "} {
				if err := tt.dst.UnmarshalText([]byte(bad)); err == nil {
					t.Errorf("UnmarshalText(%q) succeeded, want an error", bad)
				}
			}
		})
	}
}

func TestUnsetIdentityEnumsDoNotMarshal(t *testing.T) {
	for _, v := range []encoding.TextMarshaler{CallerMode(0), Trigger(0), Category(0), SecretProvider(0), ReservationState(0), ApprovalState(0), Role(0), Effect(200)} {
		if b, err := v.MarshalText(); err == nil {
			t.Errorf("%T(%v) marshalled to %q, want an error", v, v, b)
		}
	}
}

// A quota that sets no money cap must differ from one that caps spending at zero.
func TestQuotaZeroCapSurvivesJSON(t *testing.T) {
	zero := Cents(0)
	for _, q := range []Quota{{ID: "none"}, {ID: "zero", MaxCents: &zero}} {
		b, err := json.Marshal(q)
		if err != nil {
			t.Fatal(err)
		}
		var got Quota
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if (got.MaxCents == nil) != (q.MaxCents == nil) {
			t.Errorf("%s: MaxCents presence changed across JSON: %s", q.ID, b)
		}
	}
}
