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
	Idempotency Idempotency             `yaml:"idempotency"`
	Operations  []Operation             `yaml:"operations"`

	byTool map[string]*Operation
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
	Tool        string `yaml:"tool"`
	Method      string `yaml:"method"`
	Path        string `yaml:"path"`
	ActionClass string `yaml:"action_class"`
	// Untrusted marks a tool whose result can hold text written by outsiders. Reading
	// it taints the agent. A tool that the profile does not list is untrusted.
	Untrusted     bool        `yaml:"untrusted"`
	Amount        *AmountSpec `yaml:"amount"`
	Currency      *FieldSpec  `yaml:"currency"`
	Symbol        *FieldSpec  `yaml:"symbol"`
	OrderType     *FieldSpec  `yaml:"order_type"`
	CountryPrefix *FieldSpec  `yaml:"country_prefix"`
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
		if route := op.Method + " " + op.Path; p.Kind == contracts.ConnectorOpenAPI {
			if routes[route] {
				return nil, fmt.Errorf("%s: duplicate route %s", op.Tool, route)
			}
			routes[route] = true
		}
	}
	return p, nil
}

func (op *Operation) check(kind contracts.ConnectorKind) error {
	if op.ActionClass != ActionRead && op.ActionClass != ActionWrite {
		return fmt.Errorf("invalid action_class %q", op.ActionClass)
	}
	if kind == contracts.ConnectorMCP && op.Method+op.Path != "" {
		return errors.New("an MCP tool has no method or path")
	}
	if kind == contracts.ConnectorOpenAPI {
		if op.Method == "" || !strings.HasPrefix(op.Path, "/") {
			return errors.New("method and path are required")
		}
		if (op.Method == "GET") != (op.ActionClass == ActionRead) {
			return errors.New("GET, and nothing else, is a read")
		}
	}
	if a := op.Amount; a != nil && (a.MinorUnits == "") == (len(a.Product) == 0) {
		return errors.New("amount needs either minor_units or product")
	}
	var fields []string
	if a := op.Amount; a != nil {
		fields = append(slices.Collect(maps.Keys(a.OnlyIf)), a.Product...)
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

// RetrySafe reports whether a call whose outcome is in doubt may be sent again. A connector
// without a profile (nil) is not.
func (p *Profile) RetrySafe() bool { return p != nil && p.Idempotency.RetrySafe }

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
