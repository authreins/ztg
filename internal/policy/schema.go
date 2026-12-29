package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/authreins/ztg/pkg/contracts"
)

const maxDocumentBytes = 256 << 10

// The prefixes that Build gives to guardrail and override IDs. No pack may use them.
const (
	orgPrefix   = "org"
	agentPrefix = "agent"
)

var (
	slugPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	currencyPattern = regexp.MustCompile(`^[A-Z]{3}$`)
)

// ValidSlug reports whether s can name an agent, a pack or a connector.
func ValidSlug(s string) bool { return slugPattern.MatchString(s) }

// Document is the YAML form of Org Guardrails, a Policy Pack or an agent's overrides.
type Document struct {
	Version int    `yaml:"version"`
	Name    string `yaml:"name"`
	// Connector is the default for a pack's rules and quotas.
	Connector string      `yaml:"connector"`
	Rules     []RuleSpec  `yaml:"rules"`
	Quotas    []QuotaSpec `yaml:"quotas"`
}

type MatchSpec struct {
	Connector string   `yaml:"connector"`
	Tools     []string `yaml:"tools"`
	Groups    []string `yaml:"groups"`
	When      string   `yaml:"when"`
}

type RuleSpec struct {
	ID        string             `yaml:"id"`
	Category  contracts.Category `yaml:"category"`
	Effect    *contracts.Effect  `yaml:"effect"`
	MatchSpec `yaml:",inline"`
	Reason    string `yaml:"reason"`
}

type QuotaSpec struct {
	ID        string `yaml:"id"`
	MatchSpec `yaml:",inline"`
	// AllConnectors makes one cap out of the calls on every connector, instead of the pack's.
	AllConnectors bool          `yaml:"all_connectors"`
	Window        time.Duration `yaml:"window"`
	MaxCalls      *wholeNumber  `yaml:"max_calls"`
	MaxCents      *wholeNumber  `yaml:"max_cents"`
	Currency      string        `yaml:"currency"`
}

// wholeNumber rejects anything not written as an integer. The YAML library would
// otherwise silently truncate 500.5 to 500.
type wholeNumber int64

func (n *wholeNumber) UnmarshalYAML(node *yaml.Node) error {
	var v int64
	if node.Tag != "!!int" || node.Decode(&v) != nil {
		return fmt.Errorf("line %d: %q is not a whole number", node.Line, node.Value)
	}
	*n = wholeNumber(v)
	return nil
}

// ParsePack reads a Policy Pack, the only document whose rules can allow a tool.
func ParsePack(data []byte) (*Document, error) {
	d, err := decode(data)
	if err != nil {
		return nil, err
	}
	if !slugPattern.MatchString(d.Name) || d.Name == orgPrefix || d.Name == agentPrefix {
		return nil, fmt.Errorf("invalid pack name %q", d.Name)
	}
	if d.Connector != "" && !slugPattern.MatchString(d.Connector) {
		return nil, fmt.Errorf("invalid connector %q", d.Connector)
	}
	setConnector := func(id string, m *MatchSpec) error {
		if m.Connector == "" {
			m.Connector = d.Connector
		}
		if m.Connector == "" {
			return fmt.Errorf("%s: connector is required, on the pack or here", id)
		}
		return nil
	}
	for i := range d.Rules {
		if err := setConnector(d.Rules[i].ID, &d.Rules[i].MatchSpec); err != nil {
			return nil, err
		}
	}
	for i := range d.Quotas {
		if d.Quotas[i].AllConnectors {
			continue
		}
		if err := setConnector(d.Quotas[i].ID, &d.Quotas[i].MatchSpec); err != nil {
			return nil, err
		}
	}
	return d, nil
}

// ParseGuardrails reads Org Guardrails, which apply to every agent.
func ParseGuardrails(data []byte) (*Document, error) { return parseTightening(data) }

// ParseOverrides reads one agent's overrides.
func ParseOverrides(data []byte) (*Document, error) { return parseTightening(data) }

// parseTightening reads a document that may only restrict what packs allow. Adding a
// quota lowers a cap, because every matching quota applies.
func parseTightening(data []byte) (*Document, error) {
	d, err := decode(data)
	if err != nil {
		return nil, err
	}
	if d.Name != "" || d.Connector != "" {
		return nil, errors.New("only packs have a name or a default connector")
	}
	for _, r := range d.Rules {
		if *r.Effect == contracts.EffectAllow {
			return nil, fmt.Errorf("%s: only packs can use ALLOW", r.ID)
		}
	}
	return d, nil
}

// decodeStrict reads one YAML document into v. It refuses unknown fields and blanks.
func decodeStrict(data []byte, v any) error {
	if len(data) > maxDocumentBytes {
		return fmt.Errorf("document is larger than %d bytes", maxDocumentBytes)
	}
	var root yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&root); err != nil {
		return fmt.Errorf("invalid YAML: %w", err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return errors.New("expected a single YAML document")
	}
	if err := rejectBlanks(&root); err != nil {
		return err
	}
	dec = yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid YAML: %w", err)
	}
	return nil
}

// Check compiles the document's conditions. Build does this too, but only for documents that
// an agent uses.
func (d *Document) Check() error {
	env, err := newEnv()
	if err != nil {
		return err
	}
	check := func(id, when string) error {
		if when == "" {
			return nil
		}
		if _, err := compileCondition(env, when); err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		return nil
	}
	for _, r := range d.Rules {
		if err := check(r.ID, r.When); err != nil {
			return err
		}
	}
	for _, q := range d.Quotas {
		if err := check(q.ID, q.When); err != nil {
			return err
		}
	}
	return nil
}

func decode(data []byte) (*Document, error) {
	var d Document
	if err := decodeStrict(data, &d); err != nil {
		return nil, err
	}
	if d.Version != 1 {
		return nil, fmt.Errorf("unsupported version %d, want 1", d.Version)
	}

	seen := map[string]bool{}
	checkID := func(id string) error {
		if !slugPattern.MatchString(id) {
			return fmt.Errorf("invalid id %q: use lowercase letters, digits and dashes", id)
		}
		if seen[id] {
			return fmt.Errorf("duplicate id %q", id)
		}
		seen[id] = true
		return nil
	}
	for _, r := range d.Rules {
		if err := checkID(r.ID); err != nil {
			return nil, err
		}
		if err := r.check(); err != nil {
			return nil, fmt.Errorf("%s: %w", r.ID, err)
		}
	}
	for i := range d.Quotas {
		q := &d.Quotas[i]
		if err := checkID(q.ID); err != nil {
			return nil, err
		}
		q.Currency = strings.ToUpper(q.Currency)
		if err := q.check(); err != nil {
			return nil, fmt.Errorf("%s: %w", q.ID, err)
		}
	}
	return &d, nil
}

// rejectBlanks refuses empty values. Decoding would treat a blank "when" or "groups"
// as if it were left out, which turns a limited rule into one that always applies.
func rejectBlanks(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode && (n.Tag == "!!null" || strings.TrimSpace(n.Value) == "") {
		return fmt.Errorf("line %d: blank value", n.Line)
	}
	for _, child := range n.Content {
		if err := rejectBlanks(child); err != nil {
			return err
		}
	}
	return nil
}

func (r RuleSpec) check() error {
	switch {
	case r.Category == 0:
		return errors.New("category is required")
	case r.Category == contracts.CategoryVelocityQuota:
		return errors.New("velocity_quota limits belong under quotas")
	case r.Effect == nil:
		return errors.New("effect is required")
	}
	return r.MatchSpec.check()
}

func (q QuotaSpec) check() error {
	switch {
	case q.Window < time.Second || q.Window%time.Second != 0:
		return errors.New("window must be a whole number of seconds, such as 24h")
	case q.MaxCalls == nil && q.MaxCents == nil:
		return errors.New("max_calls or max_cents is required")
	case q.MaxCalls != nil && *q.MaxCalls < 0:
		return errors.New("max_calls must not be negative")
	case q.MaxCents != nil && *q.MaxCents < 0:
		return errors.New("max_cents must not be negative")
	case q.MaxCents != nil && !currencyPattern.MatchString(q.Currency):
		return errors.New("max_cents needs a three-letter currency")
	case q.MaxCents == nil && q.Currency != "":
		return errors.New("currency needs max_cents")
	case q.AllConnectors && q.Connector != "":
		return errors.New("a quota has either all_connectors or a connector")
	}
	return q.MatchSpec.check()
}

func (m MatchSpec) check() error {
	if len(m.Tools) == 0 {
		return errors.New("tools must list at least one tool name")
	}
	for _, tool := range m.Tools {
		if tool != "*" && strings.Contains(tool, "*") {
			return fmt.Errorf("tool %q: use exact names, or \"*\" alone for every tool", tool)
		}
	}
	if m.Groups != nil && len(m.Groups) == 0 {
		return errors.New("groups must list at least one group, or be left out")
	}
	if m.Connector != "" && !slugPattern.MatchString(m.Connector) {
		return fmt.Errorf("invalid connector %q", m.Connector)
	}
	return nil
}
