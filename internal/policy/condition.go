package policy

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"

	"github.com/authreins/ztg/pkg/contracts"
)

// maxConditionCost bounds the work one condition may do, so a call with large
// arguments cannot stall the runtime.
const maxConditionCost = 10_000

// Attributes are the canonical facts that a Connector Profile extracts from a call.
// An empty one counts as missing.
type Attributes struct {
	ActionClass   string
	AmountCents   *contracts.Cents
	Currency      string
	Symbol        string
	OrderType     string
	CountryPrefix string
}

// attributeNames maps each attribute to the words the summary uses for it.
var attributeNames = map[string]string{
	"action_class":   "the action class",
	"amount_cents":   "the amount",
	"currency":       "the currency",
	"symbol":         "the symbol",
	"order_type":     "the order type",
	"country_prefix": "the country prefix",
}

func (a Attributes) values() map[string]any {
	m := map[string]any{}
	if a.AmountCents != nil {
		m["amount_cents"] = int64(*a.AmountCents)
	}
	for name, v := range map[string]string{
		"action_class": a.ActionClass, "currency": a.Currency, "symbol": a.Symbol,
		"order_type": a.OrderType, "country_prefix": a.CountryPrefix,
	} {
		if v != "" {
			m[name] = v
		}
	}
	return m
}

func newEnv() (*cel.Env, error) {
	object := cel.MapType(cel.StringType, cel.DynType)
	return cel.NewEnv(
		cel.Variable("args", object),
		cel.Variable("call", object),
		cel.Variable("trigger", cel.StringType),
		cel.Variable("tainted", cel.BoolType),
	)
}

type condition struct {
	source  string
	expr    ast.Expr
	program cel.Program
	// fields holds every field name in the source. Errors may name only these.
	fields map[string]bool
	// usesInput is false when changing the arguments cannot change the result.
	usesInput bool
}

func compileCondition(env *cel.Env, source string) (*condition, error) {
	checked, iss := env.Compile(source)
	if iss.Err() != nil {
		return nil, fmt.Errorf("invalid condition: %w", iss.Err())
	}
	if checked.OutputType() != cel.BoolType {
		return nil, fmt.Errorf("condition must be true or false, not %s", checked.OutputType())
	}
	c := &condition{source: source, expr: checked.NativeRep().Expr(), fields: map[string]bool{}}
	var err error
	ast.PreOrderVisit(c.expr, ast.NewExprVisitor(func(e ast.Expr) {
		if e.Kind() == ast.IdentKind && (e.AsIdent() == "args" || e.AsIdent() == "call") {
			c.usesInput = true
		}
		root, field, ok := fieldAccess(e)
		if !ok {
			return
		}
		c.fields[field] = true
		if root == "call" && attributeNames[field] == "" {
			err = fmt.Errorf("unknown attribute call.%s", field)
		}
	}))
	if err != nil {
		return nil, err
	}
	c.program, err = env.Program(checked, cel.CostLimit(maxConditionCost))
	return c, err
}

// fieldAccess recognizes x.field and x["field"]. Root is x when x is a plain name.
func fieldAccess(e ast.Expr) (root, field string, ok bool) {
	var operand ast.Expr
	switch e.Kind() {
	case ast.SelectKind:
		operand, field = e.AsSelect().Operand(), e.AsSelect().FieldName()
	case ast.CallKind:
		c := e.AsCall()
		if c.FunctionName() != operators.Index || c.Args()[1].Kind() != ast.LiteralKind {
			return "", "", false
		}
		s, isString := c.Args()[1].AsLiteral().Value().(string)
		if !isString {
			return "", "", false
		}
		operand, field = c.Args()[0], s
	default:
		return "", "", false
	}
	if operand.Kind() == ast.IdentKind {
		root = operand.AsIdent()
	}
	return root, field, true
}

// evalError is safe to show to an agent.
type evalError struct{ field string }

func (e *evalError) violation(ruleID string) contracts.Violation {
	v := contracts.Violation{RuleID: ruleID, Field: e.field, Message: "the rule could not be evaluated for these arguments"}
	if e.field != "" {
		v.Message = fmt.Sprintf("missing field %q", e.field)
	}
	return v
}

// eval reports whether the condition holds. A nil condition always does.
func (c *condition) eval(vars map[string]any) (bool, *evalError) {
	if c == nil {
		return true, nil
	}
	out, _, err := c.program.Eval(vars)
	if err != nil {
		// CEL has no typed error for a missing key. Matching the name against the
		// rule's own fields keeps argument values out of the message.
		if _, key, found := strings.Cut(err.Error(), "no such key: "); found && c.fields[key] {
			return false, &evalError{field: key}
		}
		return false, &evalError{}
	}
	held, ok := out.Value().(bool)
	if !ok {
		return false, &evalError{}
	}
	return held, nil
}

var errArgs = errors.New("arguments must be one JSON object without duplicate keys")

// operatorWords puts comparisons into words for the summary.
var operatorWords = map[string]string{
	operators.Equals:        "is",
	operators.NotEquals:     "is not",
	operators.Less:          "is less than",
	operators.LessEquals:    "is at most",
	operators.Greater:       "is more than",
	operators.GreaterEquals: "is at least",
	operators.In:            "is one of",
}

// describe renders the condition in plain English. It quotes the source unchanged
// when any part has no exact wording, so a summary never misstates a rule.
// Amounts are in cents unless their currency is known.
func (c *condition) describe(currency string) string {
	if text, ok := describe(c.expr, currency); ok {
		return "if " + text
	}
	return "if this holds: " + c.source
}

// requires reports whether c can only hold if part does, because it is one of the conditions
// that c joins with "and".
func (c *condition) requires(part *condition) bool {
	want, ok := describe(part.expr, "")
	if c == nil || !ok {
		return false
	}
	var joined func(e ast.Expr) bool
	joined = func(e ast.Expr) bool {
		if e.Kind() == ast.CallKind && e.AsCall().FunctionName() == operators.LogicalAnd {
			return slices.ContainsFunc(e.AsCall().Args(), joined)
		}
		got, ok := describe(e, "")
		return ok && got == want
	}
	return joined(c.expr)
}

func describe(e ast.Expr, currency string) (string, bool) {
	switch e.Kind() {
	case ast.IdentKind:
		if e.AsIdent() == "tainted" {
			return "the agent recently read untrusted content", true
		}
	case ast.SelectKind:
		if name, ok := describePresence(e); ok {
			return name + " is given", true
		}
	case ast.CallKind:
		return describeCall(e.AsCall(), currency)
	}
	return "", false
}

func describeCall(c ast.CallExpr, currency string) (string, bool) {
	args := c.Args()
	switch op := c.FunctionName(); op {
	case operators.LogicalAnd, operators.LogicalOr:
		word := map[string]string{operators.LogicalAnd: " and ", operators.LogicalOr: " or "}[op]
		var parts []string
		for _, a := range args {
			text, ok := describe(a, currency)
			if !ok {
				return "", false
			}
			if a.Kind() == ast.CallKind && a.AsCall().FunctionName() != op &&
				slices.Contains([]string{operators.LogicalAnd, operators.LogicalOr}, a.AsCall().FunctionName()) {
				text = "(" + text + ")"
			}
			parts = append(parts, text)
		}
		return strings.Join(parts, word), true
	case operators.LogicalNot:
		if name, ok := describePresence(args[0]); ok {
			return name + " is not given", true
		}
		if args[0].Kind() == ast.CallKind && args[0].AsCall().FunctionName() == operators.In {
			in := args[0].AsCall().Args()
			left, okLeft := describeField(in[0])
			right, okRight := describeValue(in[1], true)
			return left + " is not one of " + right, okLeft && okRight
		}
	default:
		word, ok := operatorWords[op]
		if !ok {
			return "", false
		}
		left, ok := describeField(args[0])
		if !ok {
			return "", false
		}
		right, ok := describeValue(args[1], op == operators.In)
		if !ok {
			return "", false
		}
		if left == attributeNames["amount_cents"] {
			cents := int64(-1)
			if op != operators.In {
				cents, _ = args[1].AsLiteral().Value().(int64)
			}
			if currency != "" && cents > 0 {
				right = money(contracts.Cents(cents), currency)
			} else {
				right += " cents"
			}
		}
		return left + " " + word + " " + right, true
	}
	return "", false
}

// describePresence names the field that a has() macro tests.
func describePresence(e ast.Expr) (string, bool) {
	if e.Kind() != ast.SelectKind || !e.AsSelect().IsTestOnly() {
		return "", false
	}
	return fieldWords(e)
}

// describeField names a field whose value is being compared.
func describeField(e ast.Expr) (string, bool) {
	if e.Kind() == ast.IdentKind && e.AsIdent() == "trigger" {
		return "the trigger", true
	}
	if e.Kind() == ast.SelectKind && e.AsSelect().IsTestOnly() {
		return "", false
	}
	return fieldWords(e)
}

func fieldWords(e ast.Expr) (string, bool) {
	root, field, ok := fieldAccess(e)
	switch {
	case ok && root == "call":
		return attributeNames[field], true
	case ok && root == "args":
		return fmt.Sprintf("%q", field), true
	}
	return "", false
}

func describeValue(e ast.Expr, list bool) (string, bool) {
	if list {
		if e.Kind() != ast.ListKind || e.AsList().Size() == 0 {
			return "", false
		}
		var items []string
		for _, el := range e.AsList().Elements() {
			text, ok := describeValue(el, false)
			if !ok {
				return "", false
			}
			items = append(items, text)
		}
		return strings.Join(items, ", "), true
	}
	if e.Kind() != ast.LiteralKind {
		return "", false
	}
	switch v := e.AsLiteral().Value().(type) {
	case string:
		return fmt.Sprintf("%q", v), true
	case int64, bool:
		return fmt.Sprint(v), true
	}
	return "", false
}
