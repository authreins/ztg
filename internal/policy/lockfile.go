package policy

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/authreins/ztg/pkg/contracts"
)

// The limits keep a hostile upstream from filling the database.
const (
	MaxTools          = 500
	MaxToolName       = 200
	maxToolDefinition = 64 << 10
)

// ErrToolChanged means that a tool is not, or no longer, what the operator looked at.
var ErrToolChanged = errors.New("a tool has changed since you looked at it, or is not offered anymore")

// Lockfile is a connector's ztg.lock.json: the tools that its upstream offers, and the exact
// definitions that an operator has approved. Every other tool is quarantined.
type Lockfile struct {
	// Tools is sorted by name.
	Tools []LockedTool `json:"tools"`
}

type LockedTool struct {
	Name string `json:"name"`
	// Offered is what the upstream sent last. It is nil if the tool was gone by then.
	Offered *Definition `json:"offered,omitempty"`
	// Approved is nil if the tool never was, or if somebody put it back into quarantine.
	Approved *Approval `json:"approved,omitempty"`
}

// Definition is everything that an agent can see of a tool before it calls it.
type Definition struct {
	Name   string         `json:"-"`
	SHA256 string         `json:"sha256"`
	JSON   jsontext.Value `json:"definition"`
}

type Approval struct {
	Definition
	By string    `json:"by"`
	At time.Time `json:"at"`
}

// ToolState is what the lockfile says about a tool.
type ToolState string

const (
	ToolQuarantined ToolState = "quarantined"
	ToolApproved    ToolState = "approved"
	// ToolChanged means that the upstream offers something else than what was approved.
	// The runtimes block it.
	ToolChanged ToolState = "changed"
	// ToolMissing means that the upstream does not offer an approved tool anymore.
	ToolMissing ToolState = "missing"
)

func (t LockedTool) State() ToolState {
	switch {
	case t.Approved == nil:
		return ToolQuarantined
	case t.Offered == nil:
		return ToolMissing
	case t.Offered.SHA256 != t.Approved.SHA256:
		return ToolChanged
	}
	return ToolApproved
}

// Define hashes a tool's definition, which is JSON. The order of its fields does not matter.
// Its errors do not name the tool, because the name comes from the upstream.
func Define(name string, definition []byte) (Definition, error) {
	if err := checkToolName(name); err != nil {
		return Definition{}, err
	}
	if len(definition) > maxToolDefinition {
		return Definition{}, fmt.Errorf("its definition is larger than %d bytes", maxToolDefinition)
	}
	v := jsontext.Value(slices.Clone(definition))
	if err := v.Canonicalize(); err != nil {
		return Definition{}, errors.New("its definition is not valid JSON")
	}
	if bytes.Contains(v, []byte(`\u0000`)) { // Postgres cannot store it
		return Definition{}, errors.New("its definition has a NUL character")
	}
	sum := sha256.Sum256(v)
	return Definition{Name: name, SHA256: hex.EncodeToString(sum[:]), JSON: v}, nil
}

// CheckNames refuses a connector and tool that cannot exist, so that nobody fills the audit log
// with them.
func CheckNames(connector, tool string) error {
	if !slugPattern.MatchString(connector) {
		return errors.New("the connector's name is not valid")
	}
	return checkToolName(tool)
}

func checkToolName(name string) error {
	if strings.TrimSpace(name) == "" || utf8.RuneCountInString(name) > MaxToolName || strings.ContainsFunc(name, unicode.IsControl) {
		return errors.New("its name is blank, too long or has control characters")
	}
	if strings.Contains(name, "*") {
		// A rule for a tool named "*" would be a rule for every tool.
		return errors.New("its name has a *")
	}
	return nil
}

// Offer records what the upstream offers now. It never approves anything. An approved tool
// that is gone stays in the lockfile, so that a short failure does not undo the approvals.
func (l *Lockfile) Offer(offered []Definition) error {
	if len(offered) > MaxTools {
		return fmt.Errorf("the upstream offers more than %d tools", MaxTools)
	}
	next := map[string]LockedTool{}
	for _, d := range offered {
		if next[d.Name].Offered != nil {
			return fmt.Errorf("the upstream offers two tools with the name %.40q", d.Name)
		}
		next[d.Name] = LockedTool{Name: d.Name, Offered: &d}
	}
	for _, t := range l.Tools {
		if t.Approved != nil {
			next[t.Name] = LockedTool{Name: t.Name, Offered: next[t.Name].Offered, Approved: t.Approved}
		}
	}
	l.Tools = l.Tools[:0:0]
	for _, t := range next {
		l.Tools = append(l.Tools, t)
	}
	slices.SortFunc(l.Tools, func(a, b LockedTool) int { return cmp.Compare(a.Name, b.Name) })
	return nil
}

// Tool returns nil if the lockfile does not know the tool.
func (l *Lockfile) Tool(name string) *LockedTool {
	if i := slices.IndexFunc(l.Tools, func(t LockedTool) bool { return t.Name == name }); i >= 0 {
		return &l.Tools[i]
	}
	return nil
}

// Approve allows the definition with this hash, which must be what the upstream offers.
func (l *Lockfile) Approve(name, sha256, by string, at time.Time) error {
	t := l.Tool(name)
	if t == nil || t.Offered == nil || t.Offered.SHA256 != sha256 {
		return fmt.Errorf("%w: %.40q", ErrToolChanged, name)
	}
	if t.State() != ToolApproved {
		t.Approved = &Approval{Definition: *t.Offered, By: by, At: at}
	}
	return nil
}

// Quarantine takes an approval back. It is no error if there is none.
func (l *Lockfile) Quarantine(name string) {
	if t := l.Tool(name); t != nil {
		t.Approved = nil
		if t.Offered == nil {
			l.Tools = slices.DeleteFunc(l.Tools, func(t LockedTool) bool { return t.Name == name })
		}
	}
}

// Approvals is the part of the lockfile that goes into a policy bundle.
func (l *Lockfile) Approvals() []contracts.ApprovedTool {
	tools := []contracts.ApprovedTool{}
	for _, t := range l.Tools {
		if t.Approved != nil {
			tools = append(tools, contracts.ApprovedTool{Name: t.Name, SHA256: t.Approved.SHA256})
		}
	}
	return tools
}

// Define hashes an operation of an OpenAPI profile.
func (op Operation) Define() (Definition, error) {
	return Define(op.Tool, fmt.Appendf(nil, `{"name":%s,"method":%s,"path":%s}`, quote(op.Tool), quote(op.Method), quote(op.Path)))
}

// Offers lists the operations of an OpenAPI profile as tools, because a REST API has no list
// of its own.
func (p *Profile) Offers() ([]Definition, error) {
	var all []Definition
	for _, op := range p.Operations {
		d, err := op.Define()
		if err != nil {
			return nil, fmt.Errorf("tool %.40q: %w", op.Tool, err)
		}
		all = append(all, d)
	}
	return all, nil
}
