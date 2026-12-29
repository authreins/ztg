package policy

import (
	"fmt"
	"strings"
	"testing"
)

func TestCountryPrefix(t *testing.T) {
	for phone, want := range map[string]string{
		"+12025550123":          "+1",    // US
		"+14165550123":          "+1",    // Canada
		"+17875550123":          "+1",    // Puerto Rico, a US territory
		"+18765550123":          "+1876", // Jamaica
		"+14735550123":          "+1473", // Grenada
		"+19005550123":          "+1900", // premium
		"+1876555012":           "",      // too short for +1
		"+447700900123":         "+44",
		"+79161234567":          "+7",
		"+33612345678":          "+33",
		"+351912345678":         "+351", // Portugal, not +35
		"+4201234567":           "+420", // Czechia, not +42
		"+8801712345678":        "+880",
		"+998901234567":         "+998",
		"+97312345678":          "+973",
		"442071838750":          "",
		"0044 7700 900123":      "",
		"+44 7700 900123":       "",
		"+447700900123,+1":      "",
		"+447700900123\n":       "",
		"whatsapp:+12025550123": "",
		"client:alice":          "",
		"":                      "",
	} {
		if got := countryPrefix(phone); got != want {
			t.Errorf("countryPrefix(%q) = %q, want %q", phone, got, want)
		}
	}
}

func profileWith(t *testing.T, op string) Operation {
	t.Helper()
	p, err := ParseProfile([]byte("version: 1\nname: p\nkind: mcp\nidempotency: {strategy: none}\noperations:\n  - {tool: pay, action_class: write, " + op + "}\n"))
	if err != nil {
		t.Fatal(err)
	}
	return p.Operation("pay")
}

func TestAmount(t *testing.T) {
	const minor, product = "amount: {minor_units: amount}", "amount: {product: [qty, price], only_if: {side: buy}}"
	const whole, nested = "amount: {product: [total]}", "amount: {minor_units: payment.amount.value, only_if: {payment.kind: card}}"
	tests := []struct {
		name, op, args, want string // want is "missing" or cents
	}{
		{"integer", minor, `{"amount":500}`, "500"},
		{"form text", minor, `{"amount":"500"}`, "500"},
		{"left out", minor, `{}`, "missing"},
		{"null", minor, `{"amount":null}`, "missing"},
		{"negative", minor, `{"amount":-500}`, "missing"},
		{"decimal", minor, `{"amount":5.5}`, "missing"},
		{"whole float", minor, `{"amount":5.0}`, "missing"},
		{"decimal text", minor, `{"amount":"5.00"}`, "missing"},
		{"plus sign", minor, `{"amount":"+500"}`, "missing"},
		{"spaces", minor, `{"amount":" 500"}`, "missing"},
		{"object", minor, `{"amount":{"value":1}}`, "missing"},
		{"too long", minor, `{"amount":"9999999999999999999"}`, "missing"},
		{"product", product, `{"side":"buy","qty":"2","price":"150.25"}`, "30050"},
		{"product of an integer", product, `{"side":"buy","qty":2,"price":"150"}`, "30000"},
		{"product rounds up", product, `{"side":"buy","qty":"0.001","price":"0.01"}`, "1"},
		{"product is exact", product, `{"side":"buy","qty":"3","price":"0.1"}`, "30"},
		{"product with a missing part", product, `{"side":"buy","qty":"2"}`, "missing"},
		{"product with an exponent", product, `{"side":"buy","qty":"1e999999999","price":"1"}`, "missing"},
		{"product with a fraction", product, `{"side":"buy","qty":"1/3","price":"1"}`, "missing"},
		{"product with a negative", product, `{"side":"buy","qty":"-2","price":"1"}`, "missing"},
		{"product with a float", product, `{"side":"buy","qty":2.5,"price":"1"}`, "250"},
		{"product overflows", product, `{"side":"buy","qty":"999999999999999","price":"999999999999999"}`, "missing"},
		{"other side", product, `{"side":"sell","qty":"2","price":"1"}`, "missing"},
		{"no side", product, `{"qty":"2","price":"1"}`, "missing"},
		{"whole units", whole, `{"total":19.99}`, "1999"},
		{"whole units that floats get wrong", whole, `{"total":1.1}`, "110"},
		{"whole units of a cent's part", whole, `{"total":0.001}`, "1"},
		{"whole units with an exponent", whole, `{"total":1.5e3}`, "150000"},
		{"whole units, negative", whole, `{"total":-19.99}`, "missing"},
		{"whole units, 15 digits", whole, `{"total":1234567890123.45}`, "123456789012345"},
		{"whole units, 16 digits", whole, `{"total":12345678901234.56}`, "missing"},
		{"whole units, tiny", whole, `{"total":1e-300}`, "missing"},
		{"nested", nested, `{"payment":{"kind":"card","amount":{"value":500}}}`, "500"},
		{"nested, other kind", nested, `{"payment":{"kind":"cash","amount":{"value":500}}}`, "missing"},
		{"nested, spelled out", nested, `{"payment.amount.value":5,"payment":{"kind":"card"}}`, "missing"},
		{"nested, no object", nested, `{"payment":"card"}`, "missing"},
		{"nested, beside the object", nested, `{"payment":"card","kind":"card","amount":{"value":500}}`, "missing"},
		{"nested, in a list", nested, `{"payment":{"kind":"card","amount":[{"value":500}]}}`, "missing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args, err := ParseArgs([]byte(tt.args))
			if err != nil {
				t.Fatal(err)
			}
			got := "missing"
			if c := profileWith(t, tt.op).Attributes(args).AmountCents; c != nil {
				got = fmt.Sprint(int64(*c))
			}
			if got != tt.want {
				t.Errorf("amount = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestTextAttributes(t *testing.T) {
	if got := profileWith(t, `currency: {field: price.currency}`).Attributes(map[string]any{"price": "5", "currency": "EUR"}); got.Currency != "" {
		t.Errorf("currency beside the object = %q", got.Currency)
	}
	if got := profileWith(t, `currency: {field: price.currency}`).Attributes(map[string]any{"price": map[string]any{"currency": "eur"}}); got.Currency != "EUR" {
		t.Errorf("nested currency = %q", got.Currency)
	}
	op := profileWith(t, `currency: {field: cur}, symbol: {field: sym, pattern: 'A|BB'}, order_type: {value: limit}`)
	for _, tt := range []struct{ args, currency, symbol string }{
		{`{"cur":"usd","sym":"A"}`, "USD", "A"},
		{`{"cur":"USDT","sym":"BB"}`, "", "BB"},
		{`{"cur":7,"sym":"ABB"}`, "", ""},
		{`{"sym":"BB\n"}`, "", ""},
	} {
		args, err := ParseArgs([]byte(tt.args))
		if err != nil {
			t.Fatal(err)
		}
		got := op.Attributes(args)
		if got.Currency != tt.currency || got.Symbol != tt.symbol || got.OrderType != "limit" || got.ActionClass != ActionWrite {
			t.Errorf("Attributes(%s) = %+v, want currency %q and symbol %q", tt.args, got, tt.currency, tt.symbol)
		}
	}
}

func TestUnknownToolIsAnUntrustedWrite(t *testing.T) {
	p, err := ParseProfile([]byte("version: 1\nname: p\nkind: mcp\nidempotency: {strategy: none}\noperations:\n  - {tool: look, action_class: read}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if op := p.Operation("look"); op.ActionClass != ActionRead || op.Untrusted {
		t.Errorf("listed read = %+v", op)
	}
	for name, p := range map[string]*Profile{"unlisted tool": p, "no profile": nil} {
		if op := p.Operation("new_tool"); op.Attributes(nil).ActionClass != ActionWrite || !op.Untrusted {
			t.Errorf("%s = %+v, want an untrusted write", name, op)
		}
	}
}

func TestParseProfileRejects(t *testing.T) {
	const good = `version: 1
name: p
kind: openapi
idempotency: {strategy: header, name: X-Key}
operations:
  - {tool: get, method: GET, path: /a, action_class: read}
  - {tool: pay, method: POST, path: /a, action_class: write, amount: {minor_units: n}, currency: {field: c}}
`
	if _, err := ParseProfile([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string][2]string{
		"version":                {"version: 1", "version: 2"},
		"name":                   {"name: p\n", "name: P!\n"},
		"kind":                   {"kind: openapi", "kind: stdio"},
		"unknown field":          {"path: /a, action_class: read", "path: /a, action_class: read, extra: 1"},
		"unknown strategy":       {"strategy: header", "strategy: query"},
		"strategy without name":  {", name: X-Key", ""},
		"none with a name":       {"strategy: header", "strategy: none"},
		"none that is safe":      {"strategy: header, name: X-Key", "strategy: none, retry_safe: true"},
		"duplicate tool":         {"tool: pay", "tool: get"},
		"duplicate route":        {"method: POST", "method: GET"},
		"write marked as a read": {"action_class: write", "action_class: read"},
		"read marked as a write": {"action_class: read", "action_class: write"},
		"unknown action class":   {"action_class: write", "action_class: destroy"},
		"no path":                {"method: GET, path: /a", "method: GET"},
		"MCP tool with a route":  {"kind: openapi", "kind: mcp"},
		"two amount sources":     {"minor_units: n", "minor_units: n, product: [a]"},
		"no amount source":       {"{minor_units: n}", "{only_if: {a: b}}"},
		"field and value":        {"{field: c}", "{field: c, value: USD}"},
		"bad pattern":            {"{field: c}", "{field: c, pattern: '('}"},
		"dot at the end":         {"{field: c}", "{field: c.}"},
		"two dots":               {"{minor_units: n}", "{minor_units: a..n}"},
		"dot in a product":       {"{minor_units: n}", "{product: [.a]}"},
		"dot in a condition":     {"{minor_units: n}", "{minor_units: n, only_if: {a.: b}}"},
	} {
		if strings.Count(good, edit[0]) != 1 {
			t.Fatalf("%s: edit must match once", name)
		}
		if _, err := ParseProfile([]byte(strings.Replace(good, edit[0], edit[1], 1))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
