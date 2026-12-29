package audit

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const redacted = "[REDACTED]"

// labeledSecret matches a value whose label says it is secret, in JSON, headers, forms,
// query strings or plain text. Quoted values may contain spaces, and an unfinished
// quote runs to the end.
const labeledSecret = `(?i:["'\\]*\b[\w-]*(?:password|passwd|passphrase|secret|token|api[_-]?key|authorization)["'\\]*\s*[:=]\s*` +
	`(?:\\+"[^"]*"?|"(?:[^"\\]|\\.)*"?|'(?:[^'\\]|\\.)*'?|(?:(?:basic|bearer)\s+)?[^\s&",;}]+))`

// secretText finds credentials and personal data inside any text. It favors removing
// too much over keeping a secret. A bare secret with no label and no known format, such
// as "the token is abc", cannot be recognized.
var secretText = regexp.MustCompile(strings.Join([]string{
	`-----BEGIN [A-Z ]*PRIVATE KEY-----(?s:.*?)(?:-----END [A-Z ]*PRIVATE KEY-----|\z)`,
	labeledSecret,
	`(?i:\bcookie\s*:\s*[^\r\n]+)`,
	`(?i:\bbearer\s+[A-Za-z0-9._~+/=-]{8,})`,
	`(?:^|\s)(?:-u|--user)\s+[^\s:]+:\S+`,                 // curl
	`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]+`,              // Stripe
	`\bwhsec_[A-Za-z0-9]+`,                                // Stripe webhooks
	`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`,                       // AWS
	`\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_\w{20,}`,   // GitHub
	`\bxox[a-z]-[A-Za-z0-9-]+`,                            // Slack
	`\bAIza[0-9A-Za-z_-]{35}`,                             // Google
	`\bsk-[A-Za-z0-9_-]{20,}`,                             // model providers
	`\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`, // JWT
	`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+`, // email
	`\+[1-9]\d{7,14}\b`,                                   // phone, E.164
	`\b\d{3}-\d{2}-\d{4}\b`,                               // US SSN
}, "|"))

var (
	urlPassword = regexp.MustCompile(`://[^\s/]*:[^\s/]*@`)
	cardNumber  = regexp.MustCompile(`\b[2-6]\d(?:[ -]?\d){11,17}\b`)
)

// Storable replaces the one character that Postgres cannot store. An agent could otherwise
// send it to keep a call out of the audit log.
func Storable(s string) string { return strings.ReplaceAll(s, "\x00", "\uFFFD") }

// RedactString removes credentials and personal data from text.
func RedactString(s string) string {
	s = Storable(s)
	// Before the email pattern, which would otherwise match "password@host".
	s = urlPassword.ReplaceAllString(s, "://"+redacted+"@")
	s = secretText.ReplaceAllString(s, redacted)
	return cardNumber.ReplaceAllStringFunc(s, func(m string) string {
		if isCard(m) {
			return redacted
		}
		return m
	})
}

// Redact returns tool arguments as JSON that is safe to store. It does not change
// args, which may still be sent upstream.
func Redact(args map[string]any) (json.RawMessage, error) {
	if args == nil {
		args = map[string]any{}
	}
	return json.Marshal(redactValue(args))
}

func redactValue(v any) any {
	switch v := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, el := range v {
			if secretKey(key) {
				el = redacted
			}
			out[RedactString(key)] = redactValue(el)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, el := range v {
			out[i] = redactValue(el)
		}
		return out
	case string:
		return RedactString(v)
	case int64:
		if s := strconv.FormatInt(v, 10); cardNumber.MatchString(s) && isCard(s) {
			return redacted
		}
	}
	return v
}

// secretKey reports whether a field's name says that its value is secret.
func secretKey(key string) bool {
	k := strings.ToLower(strings.NewReplacer("-", "", "_", "", " ", "", ".", "").Replace(key))
	return strings.HasSuffix(k, "token") ||
		slices.Contains([]string{"auth", "cvc", "cvv", "cvv2", "jwt", "pin", "ssn"}, k) ||
		slices.ContainsFunc([]string{
			"accesskey", "apikey", "authorization", "cookie", "credential", "passphrase", "passwd", "password", "privatekey", "secret",
		}, func(part string) bool { return strings.Contains(k, part) })
}

// isCard applies the Luhn check, which card numbers pass and most other long numbers
// do not.
func isCard(s string) bool {
	sum, double := 0, false
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] < '0' || s[i] > '9' {
			continue
		}
		d := int(s[i] - '0')
		if double {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}
