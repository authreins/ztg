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

func TestAnswer(t *testing.T) {
	const text = "version: 1\nname: p\nkind: openapi\nidempotency: {strategy: none}\noperations:\n  - {tool: pay, method: POST, path: /a, action_class: write, answer: ANSWER}\n"
	parse := func(answer string) (*AnswerSpec, error) {
		p, err := ParseProfile([]byte(strings.Replace(text, "ANSWER", answer, 1)))
		if err != nil {
			return nil, err
		}
		return p.Operation("pay").Answer, nil
	}
	a, err := parse(`{done: {object: refund, state.ok: "yes"}, held: {error.code: wait, error.type: wait}}`)
	if err != nil {
		t.Fatal(err)
	}
	state := map[string]any{"ok": "yes"}
	for name, tt := range map[string]struct {
		answer          map[string]any
		confirms, holds bool
	}{
		"all values":    {map[string]any{"object": "refund", "state": state, "more": 1}, true, false},
		"one is wrong":  {map[string]any{"object": "approval", "state": state}, false, false},
		"one is gone":   {map[string]any{"object": "refund"}, false, false},
		"no text":       {map[string]any{"object": map[string]any{}, "state": state}, false, false},
		"nothing":       {nil, false, false},
		"held by code":  {map[string]any{"error": map[string]any{"code": "wait"}}, false, true},
		"held by type":  {map[string]any{"error": map[string]any{"code": "x", "type": "wait"}}, false, true},
		"another error": {map[string]any{"error": map[string]any{"code": "x"}}, false, false},
	} {
		if a.Confirms(tt.answer) != tt.confirms || a.Holds(tt.answer) != tt.holds {
			t.Errorf("%s: confirms %t, holds %t", name, !tt.confirms, !tt.holds)
		}
	}
	if a = nil; !a.Confirms(nil) || a.Holds(nil) || a.Refuses("") {
		t.Error("without a spec, the usual signs must count")
	}
	for _, bad := range []string{"{}", "{done: {a.: x}}", "{held: {.a: x}}", "{refused: x}", "{done: {a: }}", "{sure: {a: x}}"} {
		if _, err := parse(bad); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
	const tool = "version: 1\nname: p\nkind: mcp\nidempotency: {strategy: none}\noperations:\n  - {tool: x, action_class: "
	for rest, ok := range map[string]bool{"write, answer: {refused: 'no .*'}}": true, "write, answer: {held: {a: b}}}": false, "read, answer: {done: {a: b}}}": false, "write, answer: {refused: '('}}": false} {
		p, err := ParseProfile([]byte(tool + rest))
		if (err == nil) != ok {
			t.Errorf("%s: %v", rest, err)
		}
		if ok && (!p.Operation("x").Answer.Refuses("no stock") || p.Operation("x").Answer.Refuses("so no stock")) {
			t.Error("the pattern must match the whole text")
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

func TestAuth(t *testing.T) {
	const text = "version: 1\nname: p\nkind: openapi\nauth: AUTH\nidempotency: {strategy: header, name: Idempotency-Key}\noperations: []\n"
	for _, auth := range []string{"{}", "{scheme: bearer}", "{scheme: basic}", "{scheme: headers, headers: [X-A]}", "{scheme: headers, headers: [Authorization, X-B]}"} {
		if _, err := ParseProfile([]byte(strings.Replace(text, "AUTH", auth, 1))); err != nil {
			t.Errorf("%s: %v", auth, err)
		}
	}
	if _, err := ParseProfile([]byte("version: 1\nname: p\nkind: mcp\nauth: {scheme: basic}\nidempotency: {strategy: none}\noperations: []\n")); err == nil {
		t.Error("an MCP profile with auth, which nobody would use, was accepted")
	}
}

// TestRetrySafe: a call is not safe to repeat if the key that makes it so cannot be sent.
func TestRetrySafe(t *testing.T) {
	for strategy, want := range map[string]bool{"{strategy: header, name: X-Key, retry_safe: true}": true, "{strategy: body_field, name: ref, retry_safe: true}": false, "{strategy: body_field, name: ref}": false} {
		p, err := ParseProfile([]byte("version: 1\nname: p\nkind: openapi\nidempotency: " + strategy + `
operations:
  - {tool: pay, method: POST, path: /a, action_class: write}
  - {tool: drop, method: DELETE, path: /a, action_class: write}
`))
		if err != nil {
			t.Fatal(err)
		}
		if p.RetrySafe("drop") != want || p.RetrySafe("pay") != strings.Contains(strategy, "retry_safe") {
			t.Errorf("%s: DELETE %t, POST %t", strategy, p.RetrySafe("drop"), p.RetrySafe("pay"))
		}
	}
	if (*Profile)(nil).RetrySafe("pay") {
		t.Error("a connector without a profile is safe")
	}
}

func TestHeaders(t *testing.T) {
	if _, err := ParseProfile([]byte("version: 1\nname: p\nkind: mcp\nidempotency: {strategy: none}\nheaders: {X-A: send}\noperations: []\n")); err == nil {
		t.Error("an MCP profile with headers was accepted")
	}
	if p, err := ParseProfile([]byte("version: 1\nname: p\nkind: openapi\nidempotency: {strategy: body_field, name: ref}\noperations: []\n")); err != nil || p.ReplacesHeader("ref") {
		t.Errorf("a field in the body counts as a header, %v", err)
	}
	p, err := ParseProfile([]byte("version: 1\nname: p\nkind: openapi\nidempotency: {strategy: header, name: X-Key}\nheaders: {X-Version: send, X-Stats: drop}\noperations: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]struct {
		known string
		use   HeaderUse
		own   bool
	}{
		"X-Version": {"X-Version", HeaderSend, false}, "x-version": {"X-Version", HeaderSend, false}, "X-STATS": {"X-Stats", HeaderDrop, false}, "x-key": {"", "", true}, "Stripe-Account": {},
	} {
		if known, use := p.Header(name); known != want.known || use != want.use || p.ReplacesHeader(name) != want.own {
			t.Errorf("%s = %q %q %t, want %+v", name, known, use, p.ReplacesHeader(name), want)
		}
	}
	for name, want := range map[string]bool{
		"Accept": true, "User-Agent": true, "authorization": true, "X-Forwarded-For": true, "x-request-id": true, "Traceparent": true, "Sec-Fetch-Mode": true, "CF-Ray": true,
		"Stripe-Account": false, "Stripe-Context": false, "Stripe-Version": false, "Cookie": false, "Content-Encoding": false, "X-Http-Method-Override": false, "X-Api-Key": false,
		"If-Match": false, "Range": false, "Prefer": false, "X-Forwarded": false, "Idempotency-Key": false, "": false, "X-Amz-Target": false, "Proxy-Authorization": false,
	} {
		if TransportHeader(name) != want {
			t.Errorf("TransportHeader(%q) = %t", name, !want)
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
		"duplicate shape":        {"path: /a, action_class: read}", "path: '/{x}', action_class: read}\n  - {tool: z, method: GET, path: '/{y}', action_class: read}"},
		"bad route":              {"path: /a, action_class: read", "path: /a/../b, action_class: read"},
		"unknown method":         {"method: POST", "method: post"},
		"unknown auth":           {"kind: openapi", "kind: openapi\nauth: {scheme: digest}"},
		"auth without headers":   {"kind: openapi", "kind: openapi\nauth: {scheme: headers}"},
		"headers alone":          {"kind: openapi", "kind: openapi\nauth: {headers: [X-A]}"},
		"basic with headers":     {"kind: openapi", "kind: openapi\nauth: {scheme: basic, headers: [X-A]}"},
		"the same header twice":  {"kind: openapi", "kind: openapi\nauth: {scheme: headers, headers: [X-A, x-a]}"},
		"key in the ID header":   {"kind: openapi", "kind: openapi\nauth: {scheme: headers, headers: [x-key]}"},
		"key as the host":        {"kind: openapi", "kind: openapi\nauth: {scheme: headers, headers: [Host]}"},
		"not a header":           {"kind: openapi", "kind: openapi\nauth: {scheme: headers, headers: ['X A']}"},
		"ID over the key":        {"name: X-Key", "name: authorization"},
		"ID as a length":         {"name: X-Key", "name: Content-Length"},
		"ID also in the path":    {"strategy: header, name: X-Key}\noperations:", "strategy: body_field, name: ref}\noperations:\n  - {tool: z, method: PUT, path: '/b/{ref}', action_class: write}"},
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
		"unknown header use":     {"kind: openapi", "kind: openapi\nheaders: {X-A: keep}"},
		"no header use":          {"kind: openapi", "kind: openapi\nheaders: {X-A: }"},
		"two spellings":          {"kind: openapi", "kind: openapi\nheaders: {X-A: send, x-a: drop}"},
		"sent key":               {"kind: openapi", "kind: openapi\nauth: {scheme: headers, headers: [X-A]}\nheaders: {x-a: send}"},
		"sent ID":                {"kind: openapi", "kind: openapi\nheaders: {x-key: send}"},
		"sent token":             {"kind: openapi", "kind: openapi\nauth: {scheme: headers, headers: [X-A]}\nheaders: {Authorization: send}"},
		"sent cookies":           {"kind: openapi", "kind: openapi\nheaders: {Cookie: send}"},
		"sent length":            {"kind: openapi", "kind: openapi\nheaders: {Content-Length: send}"},
		"sent proxy header":      {"kind: openapi", "kind: openapi\nheaders: {X-Forwarded-For: send}"},
		"dropped encoding":       {"kind: openapi", "kind: openapi\nheaders: {Content-Encoding: drop}"},
		"odd header":             {"kind: openapi", "kind: openapi\nheaders: {'X A': send}"},
		"pattern for nothing":    {"path: /a, action_class: read", "path: '/{x}', params: {y: a}, action_class: read"},
		"empty pattern":          {"path: /a, action_class: read", "path: '/{x}', params: {x: }, action_class: read"},
		"bad path pattern":       {"path: /a, action_class: read", "path: '/{x}', params: {x: '('}, action_class: read"},
		"pattern without path":   {"path: /a, action_class: read", "path: /a, params: {'': a}, action_class: read"},
		"query of a read":        {"path: /a, action_class: read", "path: /a, query: [x], action_class: read"},
		"query without a name":   {"path: /a, action_class: write", "path: /a, query: [''], action_class: write"},
		"ID in the query":        {"strategy: header, name: X-Key}\noperations:", "strategy: body_field, name: ref}\noperations:\n  - {tool: z, method: PUT, path: /b, query: [Ref], action_class: write}"},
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
