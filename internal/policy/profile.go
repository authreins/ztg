package policy

import (
	"errors"
	"fmt"
	"maps"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/authreins/ztg/pkg/contracts"
)

// The two action classes. A tool that its profile does not list counts as a write.
const (
	ActionRead  = "read"
	ActionWrite = "write"
)

// Profile is a Connector Profile: how one vendor's calls map to canonical attributes.
// An attribute that cannot be read for certain is left out, so rules that need it deny
// the call.
type Profile struct {
	Version     int                     `yaml:"version"`
	Name        string                  `yaml:"name"`
	Kind        contracts.ConnectorKind `yaml:"kind"`
	Auth        Auth                    `yaml:"auth"`
	Idempotency Idempotency             `yaml:"idempotency"`
	// Headers are the vendor's own headers that an agent may send. A call with any other one
	// is refused, because it would mean something else without it.
	Headers    map[string]HeaderUse `yaml:"headers"`
	Operations []Operation          `yaml:"operations"`

	byTool map[string]*Operation
}

// Auth is how a REST API wants its key. Without it, the key is a bearer token.
type Auth struct {
	// Scheme is bearer, basic or headers. For basic, the secret is "user:password".
	Scheme string `yaml:"scheme"`
	// Headers are those that hold the key. With more than one, the secret has a part for each,
	// in the same order, with colons in between.
	Headers []string `yaml:"headers"`
}

// Idempotency is how a write carries ZTG's idempotency key.
type Idempotency struct {
	// Strategy is header, body_field or none.
	Strategy string `yaml:"strategy"`
	// Name is the header or body field.
	Name string `yaml:"name"`
	// RetrySafe means the vendor answers a repeated key with the first call's result
	// instead of running it again. Without it, a call whose outcome is in doubt is
	// never sent twice, and the key only helps to find out what happened.
	RetrySafe bool `yaml:"retry_safe"`
}

// Operation is one tool. An OpenAPI tool is a method and path, and its arguments are
// the path, query and body parameters together.
type Operation struct {
	Tool   string `yaml:"tool"`
	Method string `yaml:"method"`
	Path   string `yaml:"path"`
	// Params are patterns for parameters of the path. A value must match as a whole, or the
	// request is not this operation. Without one, "/invoices/{id}" is also "/invoices/search".
	Params map[string]*pattern `yaml:"params"`
	// Query names the fields that a request with a body has in its query. All others must be
	// in the body, because a server may ignore one that is in the wrong place.
	Query       []string `yaml:"query"`
	ActionClass string   `yaml:"action_class"`
	// Untrusted marks a tool whose result can hold text written by outsiders. Reading
	// it taints the agent. A tool that the profile does not list is untrusted.
	Untrusted     bool        `yaml:"untrusted"`
	Amount        *AmountSpec `yaml:"amount"`
	Currency      *FieldSpec  `yaml:"currency"`
	Symbol        *FieldSpec  `yaml:"symbol"`
	OrderType     *FieldSpec  `yaml:"order_type"`
	CountryPrefix *FieldSpec  `yaml:"country_prefix"`
	// Answer is for writes whose answers need a closer look.
	Answer *AnswerSpec `yaml:"answer"`

	route []segment // of an OpenAPI tool
}

// FieldSpec reads a text attribute from an argument, or gives it a fixed value. In Field and
// in AmountSpec, a dot leads into an object: "payment.amount". Lists cannot be read.
type FieldSpec struct {
	Field string `yaml:"field"`
	Value string `yaml:"value"`
	// Pattern must match the whole value, or the attribute is left out.
	Pattern *pattern `yaml:"pattern"`
}

// AmountSpec reads the amount of money at stake.
type AmountSpec struct {
	// MinorUnits is an argument that already holds cents.
	MinorUnits string `yaml:"minor_units"`
	// Product is a list of decimal arguments whose product is the amount in whole
	// currency units, such as quantity and price, or just the amount. It is rounded up.
	Product []string `yaml:"product"`
	// OnlyIf leaves the amount out unless every argument here has the given value.
	OnlyIf map[string]string `yaml:"only_if"`
}

// AnswerSpec says what a vendor's answer to a write proves, for vendors whose usual signs of
// success and failure are not enough. Fields work as in FieldSpec. A nil one changes nothing.
type AnswerSpec struct {
	// Done has the values that every successful answer has. One without them, such as "a person
	// must confirm this first", leaves the call in doubt.
	Done map[string]string `yaml:"done"`
	// Held has values of a REST API's errors that do not rule out that the call still happens.
	// One of them is enough to leave the call in doubt.
	Held map[string]string `yaml:"held"`
	// Refused is for the text of a failed MCP tool. If it matches, nothing has happened.
	Refused *pattern `yaml:"refused"`
}

// Confirms reports whether an answer without an error proves that the call happened.
func (a *AnswerSpec) Confirms(answer map[string]any) bool {
	if a == nil {
		return true
	}
	for field, want := range a.Done {
		if argument(answer, field) != want {
			return false
		}
	}
	return true
}

// Holds reports whether the call may still happen although the vendor answered with an error.
func (a *AnswerSpec) Holds(answer map[string]any) bool {
	if a == nil {
		return false
	}
	for field, value := range a.Held {
		if argument(answer, field) == value {
			return true
		}
	}
	return false
}

// Refuses reports whether the text of a failed tool proves that nothing has happened.
func (a *AnswerSpec) Refuses(text string) bool {
	return a != nil && a.Refused != nil && a.Refused.re.MatchString(text)
}

type pattern struct{ re *regexp.Regexp }

func (p *pattern) UnmarshalText(text []byte) (err error) {
	p.re, err = regexp.Compile(`^(?:` + string(text) + `)$`)
	return err
}

// ParseProfile reads a Connector Profile.
func ParseProfile(data []byte) (*Profile, error) {
	p := &Profile{byTool: map[string]*Operation{}}
	if err := decodeStrict(data, p); err != nil {
		return nil, err
	}
	switch {
	case p.Version != 1:
		return nil, fmt.Errorf("unsupported version %d, want 1", p.Version)
	case !slugPattern.MatchString(p.Name):
		return nil, fmt.Errorf("invalid profile name %q", p.Name)
	case p.Kind == 0:
		return nil, errors.New("kind is required: mcp or openapi")
	}
	switch p.Idempotency.Strategy {
	case "header", "body_field":
		if p.Idempotency.Name == "" {
			return nil, errors.New("idempotency needs the name of the header or field")
		}
	case "none":
		if p.Idempotency.Name != "" || p.Idempotency.RetrySafe {
			return nil, errors.New("idempotency strategy none takes no name and is never retry_safe")
		}
	default:
		return nil, fmt.Errorf("invalid idempotency strategy %q", p.Idempotency.Strategy)
	}
	if err := p.checkAuth(); err != nil {
		return nil, err
	}
	if err := p.checkHeaders(); err != nil {
		return nil, err
	}
	routes := map[string]bool{}
	for i := range p.Operations {
		op := &p.Operations[i]
		if op.Tool == "" || p.byTool[op.Tool] != nil {
			return nil, fmt.Errorf("missing or duplicate tool %q", op.Tool)
		}
		p.byTool[op.Tool] = op
		if err := op.check(p.Kind); err != nil {
			return nil, fmt.Errorf("%s: %w", op.Tool, err)
		}
		if p.Kind == contracts.ConnectorOpenAPI {
			route := op.Method + " " + shape(op.route)
			if routes[route] {
				return nil, fmt.Errorf("%s: duplicate route %s %s", op.Tool, op.Method, op.Path)
			}
			routes[route] = true
			if p.Idempotency.Strategy == "body_field" && (op.hasParam(p.Idempotency.Name) || op.InQuery(p.Idempotency.Name)) {
				return nil, fmt.Errorf("%s: the path or query has a parameter with the name of the idempotency field", op.Tool)
			}
		}
	}
	return p, nil
}

// headerPattern leaves out some characters that HTTP would allow but nobody uses.
var headerPattern = regexp.MustCompile(`^[A-Za-z0-9-]{1,100}$`)

// checkHeader refuses headers that are not free to use.
func checkHeader(name string) error {
	switch strings.ToLower(name) {
	case "accept", "connection", "content-encoding", "content-length", "content-type", "expect", "host", "te", "trailer", "transfer-encoding", "upgrade", "user-agent":
		return fmt.Errorf("the header %q has another meaning", name)
	}
	if !headerPattern.MatchString(name) {
		return fmt.Errorf("invalid header %q", name)
	}
	return nil
}

func (p *Profile) checkAuth() error {
	switch p.Auth.Scheme {
	case "", "bearer", "basic", "headers":
	default:
		return fmt.Errorf("invalid auth scheme %q, want bearer, basic or headers", p.Auth.Scheme)
	}
	if p.Kind == contracts.ConnectorMCP && p.Auth.Scheme != "" {
		// shortcut: MCP servers get a bearer token, revisit when someone needs one that wants
		// something else. Its tools are listed before it has a profile.
		return errors.New("auth is only for openapi")
	}
	if (p.Auth.Scheme == "headers") != (len(p.Auth.Headers) > 0) {
		return errors.New("auth needs headers with the scheme headers, and only then")
	}
	used := map[string]bool{"authorization": p.Auth.Scheme != "headers"}
	headers := p.Auth.Headers
	if p.Idempotency.Strategy == "header" {
		headers = append(slices.Clone(headers), p.Idempotency.Name)
	}
	for _, name := range headers {
		if err := checkHeader(name); err != nil {
			return err
		}
		if used[strings.ToLower(name)] {
			return fmt.Errorf("the header %q is used twice", name)
		}
		used[strings.ToLower(name)] = true
	}
	return nil
}

func (op *Operation) check(kind contracts.ConnectorKind) error {
	if op.ActionClass != ActionRead && op.ActionClass != ActionWrite {
		return fmt.Errorf("invalid action_class %q", op.ActionClass)
	}
	if kind == contracts.ConnectorMCP && op.Method+op.Path != "" {
		return errors.New("an MCP tool has no method or path")
	}
	if kind == contracts.ConnectorOpenAPI {
		if !slices.Contains([]string{"GET", "POST", "PUT", "PATCH", "DELETE"}, op.Method) {
			return fmt.Errorf("invalid method %q", op.Method)
		}
		var err error
		if op.route, err = parseRoute(op.Path); err != nil {
			return err
		}
		if (op.Method == "GET") != (op.ActionClass == ActionRead) {
			return errors.New("GET, and nothing else, is a read")
		}
	}
	for name := range op.Params {
		if !op.hasParam(name) {
			return fmt.Errorf("the path has no parameter %q", name)
		}
	}
	if len(op.Query) > 0 && (kind != contracts.ConnectorOpenAPI || !op.HasBody()) {
		return errors.New("query lists names, and only for a request with a body")
	}
	if a := op.Amount; a != nil && (a.MinorUnits == "") == (len(a.Product) == 0) {
		return errors.New("amount needs either minor_units or product")
	}
	var fields []string
	if a := op.Answer; a != nil {
		switch {
		case op.ActionClass != ActionWrite:
			return errors.New("answer is only for a write")
		case len(a.Held) > 0 && kind != contracts.ConnectorOpenAPI:
			return errors.New("held is only for openapi")
		case a.Refused != nil && kind != contracts.ConnectorMCP:
			return errors.New("refused is only for mcp")
		case len(a.Done)+len(a.Held) == 0 && a.Refused == nil:
			return errors.New("answer needs done, held or refused")
		}
		fields = slices.AppendSeq(slices.Collect(maps.Keys(a.Done)), maps.Keys(a.Held))
	}
	if a := op.Amount; a != nil {
		fields = append(slices.AppendSeq(fields, maps.Keys(a.OnlyIf)), a.Product...)
		if a.MinorUnits != "" {
			fields = append(fields, a.MinorUnits)
		}
	}
	for _, f := range []*FieldSpec{op.Currency, op.Symbol, op.OrderType, op.CountryPrefix} {
		if f != nil && (f.Field == "") == (f.Value == "") {
			return errors.New("an attribute needs either field or value")
		}
		if f != nil && f.Field != "" {
			fields = append(fields, f.Field)
		}
	}
	for _, f := range fields {
		if slices.Contains(strings.Split(f, "."), "") {
			return fmt.Errorf("invalid field %q", f)
		}
	}
	return nil
}

func (op *Operation) hasParam(name string) bool {
	return slices.ContainsFunc(op.route, func(s segment) bool { return s.param == name })
}

// InQuery reports whether a request with a body has this field in its query. Case does not
// matter, so that no field can pass for another one.
func (op Operation) InQuery(name string) bool {
	return slices.ContainsFunc(op.Query, func(q string) bool { return strings.EqualFold(q, name) })
}

// HasBody reports whether a request can carry fields in its body. ZTG adds none to a DELETE,
// because some servers refuse that.
func (op Operation) HasBody() bool { return op.Method != "GET" && op.Method != "DELETE" }

// RetrySafe reports whether a call of a tool may be sent again when its outcome is in doubt. A
// connector without a profile (nil) never says so, and a key that cannot be sent does not count.
func (p *Profile) RetrySafe(tool string) bool {
	return p != nil && p.Idempotency.RetrySafe && (p.Idempotency.Strategy != "body_field" || p.Operation(tool).HasBody())
}

// Knows reports whether the profile lists a tool.
func (p *Profile) Knows(tool string) bool { return p != nil && p.byTool[tool] != nil }

// Operation returns what the profile says about a tool. A tool it does not list, and any
// tool of a connector without a profile (nil), is an untrusted write that nothing else is
// known about.
func (p *Profile) Operation(tool string) Operation {
	if p.Knows(tool) {
		return *p.byTool[tool]
	}
	return Operation{Tool: tool, ActionClass: ActionWrite, Untrusted: true}
}

// Attributes extracts the canonical facts of one call. Args must come from ParseArgs.
func (op Operation) Attributes(args map[string]any) Attributes {
	a := Attributes{
		ActionClass:   op.ActionClass,
		AmountCents:   op.Amount.read(args),
		Currency:      strings.ToUpper(op.Currency.read(args)),
		Symbol:        op.Symbol.read(args),
		OrderType:     op.OrderType.read(args),
		CountryPrefix: countryPrefix(op.CountryPrefix.read(args)),
	}
	if !currencyPattern.MatchString(a.Currency) {
		a.Currency = ""
	}
	return a
}

func (f *FieldSpec) read(args map[string]any) string {
	if f == nil {
		return ""
	}
	if f.Value != "" {
		return f.Value
	}
	s, _ := argument(args, f.Field).(string)
	if f.Pattern != nil && !f.Pattern.re.MatchString(s) {
		return ""
	}
	return s
}

var (
	wholePattern = regexp.MustCompile(`^[0-9]{1,18}$`)
	// The length limits also keep the arithmetic below small.
	decimalPattern = regexp.MustCompile(`^[0-9]{1,15}(\.[0-9]{1,15})?$`)
)

func (a *AmountSpec) read(args map[string]any) *contracts.Cents {
	if a == nil {
		return nil
	}
	for field, want := range a.OnlyIf {
		if argument(args, field) != want {
			return nil
		}
	}
	if a.MinorUnits != "" {
		s, ok := numberText(argument(args, a.MinorUnits))
		if !ok || !wholePattern.MatchString(s) {
			return nil
		}
		return roundUp(rational(s))
	}
	total := big.NewRat(100, 1)
	for _, field := range a.Product {
		v := argument(args, field)
		if f, ok := v.(float64); ok {
			v = decimalText(f)
		}
		s, ok := numberText(v)
		if !ok || !decimalPattern.MatchString(s) {
			return nil
		}
		total.Mul(total, rational(s))
	}
	return roundUp(total)
}

// argument finds the argument that a profile names, or returns nil.
func argument(args map[string]any, field string) any {
	for {
		first, rest, nested := strings.Cut(field, ".")
		if !nested {
			return args[field]
		}
		args, _ = args[first].(map[string]any)
		field = rest
	}
}

// decimalText returns the digits of a JSON decimal. A float64 keeps up to 15 of them exactly.
// With more it returns "", and the amount counts as missing. Digits that a float64 cannot
// hold at all, as in 100.00000000000000001, are lost, but they are far less than a cent.
func decimalText(f float64) string {
	s := strconv.FormatFloat(f, 'f', -1, 64)
	if len(strings.Trim(strings.Replace(s, ".", "", 1), "0")) > 15 {
		return ""
	}
	return s
}

// numberText returns the digits of a number sent as text or as a JSON integer.
func numberText(v any) (string, bool) {
	switch v := v.(type) {
	case string:
		return v, true
	case int64:
		return fmt.Sprint(v), true
	}
	return "", false
}

// rational converts text that a pattern above has accepted.
func rational(s string) *big.Rat {
	r, _ := new(big.Rat).SetString(s)
	return r
}

func roundUp(r *big.Rat) *contracts.Cents {
	q, rem := new(big.Int).QuoRem(r.Num(), r.Denom(), new(big.Int))
	if rem.Sign() > 0 {
		q.Add(q, big.NewInt(1))
	}
	if !q.IsInt64() {
		return nil
	}
	c := contracts.Cents(q.Int64())
	return &c
}

var (
	phonePattern = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)
	// Every country calling code has three digits except +1, +7 and these.
	twoDigitCodes = regexp.MustCompile(`^\+(2[07]|3[0-469]|4[013-9]|5[1-8]|6[0-6]|8[1246]|9[0-58])`)
	// Area codes inside +1 that belong to other countries or to premium numbers. They
	// cost far more than the US and Canada and are common toll-fraud targets.
	foreignAreaCodes = regexp.MustCompile(`^\+1(242|246|264|268|284|345|441|473|649|658|664|721|758|767|784|809|829|849|868|869|876|900)`)
)

// countryPrefix returns the calling code of an E.164 phone number, such as "+44". For
// the area codes above it includes the area code, such as "+1876", so a rule that
// allows "+1" does not cover them. Anything but a phone number gives "".
func countryPrefix(phone string) string {
	switch {
	case !phonePattern.MatchString(phone):
		return ""
	case strings.HasPrefix(phone, "+1"):
		if len(phone) != len("+12025550123") {
			return ""
		}
		if foreignAreaCodes.MatchString(phone) {
			return phone[:5]
		}
		return "+1"
	case strings.HasPrefix(phone, "+7"):
		return "+7"
	case twoDigitCodes.MatchString(phone):
		return phone[:3]
	}
	return phone[:4]
}
