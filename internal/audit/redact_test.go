package audit

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Fake credentials are assembled at run time, so secret scanners ignore this file.
var (
	fakeStripe = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
	fakeAWS    = "AKIA" + "IOSFODNN7EXAMPLE"
	fakeJWT    = "eyJ" + "hbGciOiJFZERTQSJ9." + "eyJ" + "zdWIiOiJ4In0.c2lnbmF0dXJl"
	fakePEM    = "-----BEGIN PRIVATE" + " KEY-----\nMIIabc\ndef==\n-----END PRIVATE" + " KEY-----"
)

func TestRedactString(t *testing.T) {
	const r = "[REDACTED]"
	tests := []struct{ name, in, want string }{
		{"stripe key", "use " + fakeStripe + " now", "use " + r + " now"},
		{"stripe restricted key", "rk_" + "test_abc123", r},
		{"stripe webhook secret", "whsec_" + "abc123", r},
		{"aws key", "id=" + fakeAWS + ";", "id=" + r + ";"},
		{"jwt", fakeJWT, r},
		{"bearer", "Bearer abcdef123456", r},
		{"github", "ghp_" + strings.Repeat("a", 36), r},
		{"slack", "xoxb-" + "123-abc", r},
		{"model provider key", "sk-" + "ant-" + strings.Repeat("a", 24), r},
		{"private key", "a " + fakePEM + " b", "a " + r + " b"},
		{"cut-off private key", "-----BEGIN RSA PRIVATE" + " KEY-----\nMIIabc", r},
		{"url password", "postgres://app:hunter2@db/x", "postgres://" + r + "@db/x"},
		{"form body", "user=bob&api_key=abc123&x=1", "user=bob&" + r + "&x=1"},
		{"json in a string", `{"password":"hunter2","n":1}`, `{` + r + `,"n":1}`},
		{"json with spaces in the value", `{"password": "correct horse battery"}`, `{` + r + `}`},
		{"email", "mail bob.smith+x@example.co.uk please", "mail " + r + " please"},
		{"phone", "call +14155550123", "call " + r},
		{"us ssn", "ssn 078-05-1120", "ssn " + r},
		{"card", "4242424242424242", r},
		{"card with spaces", "pay 4242 4242 4242 4242 now", "pay " + r + " now"},
		{"not a card", "4242424242424243", "4242424242424243"},
		{"timestamp", "1798761600000", "1798761600000"},
		{"object IDs", "ch_3MmlLrLkdIwHu7ix0snN0B15 AAPL 2027-01-01", "ch_3MmlLrLkdIwHu7ix0snN0B15 AAPL 2027-01-01"},
		{"uuid", "0190a000-0000-7000-8000-000000000001", "0190a000-0000-7000-8000-000000000001"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := RedactString(tt.in); got != tt.want {
				t.Errorf("got  %q\nwant %q", got, tt.want)
			}
		})
	}
}

// Each text hides CANARY the way real credentials turn up in arguments and messages.
func TestCredentialsNeverSurvive(t *testing.T) {
	for _, s := range []string{
		"Authorization: Basic CANARY", "authorization: CANARY", "Authorization: Bearer CANARY", "x-api-key: CANARY",
		"password: CANARY", "PASSWORD = CANARY", "passphrase: CANARY", "client-secret=CANARY", "Cookie: session=CANARY; id=CANARY",
		`{"apiKey": "CANARY"}`, `{"Authorization":"Basic CANARY"}`, `{'password': 'my CANARY'}`, `{\"password\":\"my CANARY\"}`,
		`{"password":"my \"quoted\" CANARY"}`, `{"password":"my CANARY`,
		"https://x/?access_token=CANARY&y=1", "redis://:CANARY@host:6379", "mysql://u:p@CANARY@h/db", "curl -u admin:CANARY https://x",
	} {
		if got := RedactString(s); strings.Contains(got, "CANARY") {
			t.Errorf("%s\nleaked as %s", s, got)
		}
	}
}

func TestRedact(t *testing.T) {
	args := func() map[string]any {
		return map[string]any{
			"amount_cents": int64(5000),
			"max_tokens":   int64(100),
			"card":         int64(4242424242424242),
			"note":         "for bob@example.com",
			"headers":      map[string]any{"Authorization": "abc", "X-Api-Key": "abc", "Accept": "json"},
			"items":        []any{map[string]any{"client_secret": map[string]any{"v": "abc"}}, fakeStripe, true, nil, 1.5},
			"accessToken":  []any{"abc"},
			"cvc":          int64(123),
			"db_password":  "abc",
			fakeAWS:        "abc",
		}
	}
	in := args()
	raw, err := Redact(in)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"[REDACTED]":"abc","accessToken":"[REDACTED]","amount_cents":5000,"card":"[REDACTED]",` +
		`"cvc":"[REDACTED]","db_password":"[REDACTED]",` +
		`"headers":{"Accept":"json","Authorization":"[REDACTED]","X-Api-Key":"[REDACTED]"},` +
		`"items":[{"client_secret":"[REDACTED]"},"[REDACTED]",true,null,1.5],"max_tokens":100,"note":"for [REDACTED]"}`
	if string(raw) != want {
		t.Errorf("got  %s\nwant %s", raw, want)
	}
	// The same map is sent upstream afterwards.
	if !reflect.DeepEqual(in, args()) {
		t.Error("Redact changed its input")
	}
	if raw, err := Redact(nil); err != nil || string(raw) != "{}" {
		t.Errorf("Redact(nil) = %s, %v", raw, err)
	}
	if !json.Valid(raw) {
		t.Error("output is not JSON")
	}
}
