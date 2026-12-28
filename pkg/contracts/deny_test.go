package contracts

import (
	"encoding/json"
	"testing"
)

func TestGracefulDenyPayloadJSON(t *testing.T) {
	id, err := ParseAuditID(canonicalID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(GracefulDenyPayload{
		Status:                    StatusRuleEvalError,
		AuditID:                   id,
		RetryableWithModification: true,
		Violations:                []Violation{{RuleID: "refund-cap", Field: "amount_cents", Message: "missing field"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"status":"RULE_EVAL_ERROR","audit_id":"` + canonicalID + `","retryable_with_modification":true,` +
		`"violations":[{"rule_id":"refund-cap","field":"amount_cents","message":"missing field"}]}`
	if string(got) != want {
		t.Errorf("payload =\n%s\nwant\n%s", got, want)
	}
}
