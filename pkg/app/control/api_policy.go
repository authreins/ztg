package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/authreins/ztg/internal/httpjson"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/internal/store/postgres"
	"github.com/authreins/ztg/internal/store/postgres/sqlcgen"
	"github.com/authreins/ztg/pkg/contracts"
)

func (a *App) listTemplates(*request) (any, error) {
	type view struct {
		Name      string `json:"name"`
		Connector string `json:"connector"`
		Source    string `json:"source_yaml"`
	}
	views := []view{}
	for _, name := range slices.Sorted(maps.Keys(a.library.Packs)) {
		views = append(views, view{name, a.library.Packs[name].Connector, string(a.library.Sources[name])})
	}
	return map[string]any{"templates": views}, nil
}

type packView struct {
	Name   string `json:"name"`
	Source string `json:"source_yaml"`
	// Template is the starter pack that it was copied from.
	Template string `json:"template,omitempty"`
	// Edited says that it differs from the version it was copied from.
	Edited bool `json:"edited"`
	// UpdateAvailable says that ZTG now has another version of the template.
	UpdateAvailable bool      `json:"update_available"`
	Agents          []string  `json:"agents"`
	UpdatedAt       time.Time `json:"updated_at"`
}

func (a *App) viewPack(p postgres.Pack) packView {
	v := packView{Name: p.Name, Source: p.Source, Template: p.Template, Agents: p.Agents, UpdatedAt: p.UpdatedAt}
	if p.Template != "" {
		v.Edited = hash(p.Source) != p.TemplateSHA256
		latest, ok := a.library.Sources[p.Template]
		v.UpdateAvailable = ok && hash(string(latest)) != p.TemplateSHA256
	}
	return v
}

func hash(source string) string {
	sum := sha256.Sum256([]byte(source))
	return hex.EncodeToString(sum[:])
}

func (a *App) listPacks(r *request) (any, error) {
	all, err := a.store.Packs(r.Context())
	if err != nil {
		return nil, err
	}
	views := []packView{}
	for _, p := range all {
		views = append(views, a.viewPack(p))
	}
	return map[string]any{"packs": views}, nil
}

func (a *App) showPack(r *request) (any, error) { return a.packAnswer(r, r.PathValue("pack")) }

func (a *App) packAnswer(r *request, name string) (any, error) {
	p, err := a.store.Pack(r.Context(), name)
	if err != nil {
		return nil, err
	}
	return a.viewPack(p), nil
}

// createPack copies a starter pack, or adds one from YAML.
func (a *App) createPack(r *request) (any, error) {
	in, err := decode[struct {
		Template string `json:"template"`
		Source   string `json:"source_yaml"`
	}](r)
	if err != nil {
		return nil, err
	}
	name := in.Template
	switch {
	case (in.Template == "") == (in.Source == ""):
		return nil, invalid("Send either template or source_yaml.")
	case in.Template != "":
		source, ok := a.library.Sources[in.Template]
		if !ok {
			return nil, invalid("There is no starter pack with this name.")
		}
		_, err = a.store.CopyTemplate(r.Context(), name, source)
	default:
		if name, err = checkPack(in.Source); err == nil {
			err = a.store.CreatePack(r.Context(), name, in.Source)
		}
	}
	if err != nil {
		return nil, err
	}
	answer, err := a.packAnswer(r, name)
	return created{answer}, err
}

func checkPack(source string) (name string, err error) {
	d, err := policy.ParsePack([]byte(source))
	if err == nil {
		err = d.Check()
	}
	if err != nil {
		return "", invalidPolicy(err)
	}
	return d.Name, nil
}

func (a *App) updatePack(r *request) (any, error) {
	in, err := decode[struct {
		Source string `json:"source_yaml"`
	}](r)
	if err != nil {
		return nil, err
	}
	name, err := checkPack(in.Source)
	if err != nil {
		return nil, err
	}
	if name != r.PathValue("pack") {
		// Quotas are counted by pack name, so a new name would start them at zero.
		return nil, invalid("A pack cannot be renamed. Create a new one instead.")
	}
	sum := ""
	if in.Source == string(a.library.Sources[name]) {
		sum = hash(in.Source)
	}
	if err := a.store.UpdatePack(r.Context(), name, in.Source, sum); err != nil {
		return nil, err
	}
	return a.packAnswer(r, name)
}

func (a *App) deletePack(r *request) (any, error) {
	return nil, a.store.DeletePack(r.Context(), r.PathValue("pack"))
}

type guardrails struct {
	YAML string `json:"yaml"`
}

func (a *App) showGuardrails(r *request) (any, error) {
	yaml, err := a.store.Guardrails(r.Context())
	return guardrails{yaml}, err
}

func (a *App) updateGuardrails(r *request) (any, error) {
	in, err := decode[guardrails](r)
	if err != nil {
		return nil, err
	}
	in.YAML = strings.TrimSpace(in.YAML)
	if err := checkTightening(in.YAML, policy.ParseGuardrails); err != nil {
		return nil, err
	}
	return in, a.store.SetGuardrails(r.Context(), in.YAML)
}

// showPolicy compares what is published with the draft, in the words that people read.
func (a *App) showPolicy(r *request) (any, error) {
	agents, err := a.store.Agents(r.Context())
	if err != nil {
		return nil, err
	}
	type agentView struct {
		ID   contracts.AgentID `json:"id"`
		Slug string            `json:"slug"`
		// Published and Draft are null if the agent is not part of it, or if it cannot be read.
		Published *policy.Summary `json:"published"`
		Draft     *policy.Summary `json:"draft"`
	}
	type connectorView struct {
		Slug string `json:"slug"`
		// Published and Draft are null in the same way.
		Published *contracts.Connector `json:"published"`
		Draft     *contracts.Connector `json:"draft"`
	}
	answer := struct {
		Active *postgres.PolicyVersion `json:"active"`
		// Delivered says that Redis has the active version, where the runtimes get it.
		Delivered bool `json:"delivered"`
		// DraftSHA256 is what publishing asks for. It is empty if the draft is not valid.
		DraftSHA256 string          `json:"draft_sha256"`
		Changed     bool            `json:"changed"`
		Problem     string          `json:"problem,omitempty"`
		Agents      []agentView     `json:"agents"`
		Connectors  []connectorView `json:"connectors"`
	}{Changed: true, Agents: []agentView{}, Connectors: []connectorView{}}

	p, err := a.policies(r.Context(), r.tenant)
	if err != nil {
		return nil, err
	}
	if answer.Active = p.active; p.active != nil {
		ctx, cancel := r.status()
		defer cancel()
		if s, err := a.bus.LatestBundle(ctx, r.tenant); err == nil {
			b, err := policy.Open(a.keys.Policy.Public().Key(), s)
			answer.Delivered = err == nil && b.Version >= p.active.Version
		}
	}
	answer.Problem = p.problem
	if p.draft != nil {
		answer.DraftSHA256 = p.draftBundle.PolicySHA256
		answer.Changed = p.published == nil || !policy.Unchanged(p.draftBundle, p.activeBundle)
	}
	for _, agent := range agents {
		answer.Agents = append(answer.Agents, agentView{agent.ID, agent.Slug, summary(p.published, agent.ID), summary(p.draft, agent.ID)})
	}
	slugs := map[string]bool{}
	for _, b := range []contracts.PolicyBundle{p.activeBundle, p.draftBundle} {
		for _, c := range b.Connectors {
			slugs[c.Slug] = true
		}
	}
	for _, slug := range slices.Sorted(maps.Keys(slugs)) {
		answer.Connectors = append(answer.Connectors, connectorView{slug, published(p.published, slug), published(p.draft, slug)})
	}
	return answer, nil
}

// policies is what is published and what would be published next.
type policies struct {
	// active is nil if nothing was published yet.
	active                    *postgres.PolicyVersion
	activeBundle, draftBundle contracts.PolicyBundle
	// published and draft are nil if there is none, or if problem says why it cannot be read.
	published, draft *policy.Compiled
	problem          string
}

func (a *App) policies(ctx context.Context, id contracts.TenantID) (p policies, err error) {
	versions, err := a.store.PolicyVersions(ctx)
	if err != nil {
		return p, err
	}
	next := int64(1)
	if len(versions) > 0 {
		p.active, next = &versions[0], versions[0].Version+1
		p.activeBundle, p.published, err = a.openVersion(ctx, id, versions[0].Version)
		if problem, ok := errors.AsType[*httpjson.Problem](err); ok {
			p.problem = problem.Message
		} else if err != nil {
			return p, err
		}
	}
	src, err := a.store.Draft(ctx, a.library.ProfileSources)
	if err == nil {
		p.draftBundle, err = buildDraft(src, next)
	}
	if err == nil {
		p.draft, err = policy.Compile(p.draftBundle)
	}
	if errors.Is(err, postgres.ErrBadDraft) {
		p.problem, err = err.Error(), nil
	}
	return p, err
}

func summary(c *policy.Compiled, agent contracts.AgentID) *policy.Summary {
	if c == nil {
		return nil
	}
	s, ok := c.Summarize(agent)
	if !ok {
		return nil
	}
	return &s
}

// published returns what a policy says about a connector, or nil.
func published(c *policy.Compiled, slug string) *contracts.Connector {
	if c == nil || c.Connector(slug) == nil {
		return nil
	}
	return &c.Connector(slug).Connector
}

// openVersion reads and verifies a published version.
func (a *App) openVersion(ctx context.Context, id contracts.TenantID, version int64) (contracts.PolicyBundle, *policy.Compiled, error) {
	s, err := a.store.PolicyVersion(ctx, version)
	if err != nil {
		return contracts.PolicyBundle{}, nil, err
	}
	b, err := a.openBundle(s, id)
	if err != nil {
		return b, nil, err
	}
	c, err := policy.Compile(b)
	if errors.Is(err, policy.ErrOldBundle) {
		err = errOldVersion
	}
	return b, c, err
}

var errOldVersion = &httpjson.Problem{Status: http.StatusConflict, Code: "VERSION_OUTDATED", Message: "This version was published by an older version of ZTG. Publish the policy again."}

func (a *App) openBundle(s contracts.SignedBundle, id contracts.TenantID) (contracts.PolicyBundle, error) {
	b, err := policy.Open(a.keys.Policy.Public().Key(), s)
	if err == nil && b.TenantID != id {
		err = policy.ErrWrongTenant
	}
	if err != nil {
		return b, &httpjson.Problem{Status: http.StatusConflict, Code: "VERSION_UNREADABLE", Message: "This version was signed with another key, or has been changed. Publish the policy again."}
	}
	return b, nil
}

func buildDraft(src policy.Source, version int64) (contracts.PolicyBundle, error) {
	src.Version, src.IssuedAt, src.Lease = version, time.Now().UTC(), policyLease
	b, err := policy.Build(src)
	if err != nil {
		return b, fmt.Errorf("%w: %w", postgres.ErrBadDraft, err)
	}
	return b, nil
}

// publishPolicy publishes exactly the draft that the user has seen, or nothing.
func (a *App) publishPolicy(r *request) (any, error) {
	in, err := decode[struct {
		Draft string `json:"draft_sha256"`
	}](r)
	if err != nil {
		return nil, err
	}
	return a.publish(r, 0, func(q *sqlcgen.Queries, version int64) (contracts.PolicyBundle, error) {
		src, err := postgres.ReadDraft(r.Context(), r.tenant, q, a.library.ProfileSources)
		if err != nil {
			return contracts.PolicyBundle{}, err
		}
		b, err := buildDraft(src, version)
		if err == nil && b.PolicySHA256 != in.Draft {
			err = &httpjson.Problem{Status: http.StatusConflict, Code: "DRAFT_CHANGED", Message: "The policy has changed since you looked at it. Check it again before you publish."}
		}
		return b, err
	})
}

// rollBackPolicy publishes an older version again, but with the connectors that are published
// now. The draft stays as it is.
func (a *App) rollBackPolicy(r *request) (any, error) {
	in, err := decode[struct {
		Version int64 `json:"version"`
	}](r)
	if err != nil {
		return nil, err
	}
	return a.publish(r, in.Version, func(q *sqlcgen.Queries, version int64) (contracts.PolicyBundle, error) {
		if in.Version == version-1 {
			return contracts.PolicyBundle{}, &httpjson.Problem{Status: http.StatusConflict, Code: "ALREADY_ACTIVE", Message: "This version is already active."}
		}
		s, err := postgres.ReadPolicyVersion(r.Context(), r.tenant, q, in.Version)
		if err != nil {
			return contracts.PolicyBundle{}, err
		}
		b, err := a.openBundle(s, r.tenant)
		if err != nil {
			return b, err
		}
		s, err = postgres.ReadPolicyVersion(r.Context(), r.tenant, q, version-1)
		if err != nil {
			return b, err
		}
		active, err := a.openBundle(s, r.tenant)
		if err != nil {
			return b, err
		}
		b, err = policy.Reissue(b, active, version, time.Now().UTC(), policyLease)
		if errors.Is(err, policy.ErrOldBundle) { // the active one is
			err = errOldVersion
		}
		return b, err
	})
}

func (a *App) publish(r *request, restores int64, build func(*sqlcgen.Queries, int64) (contracts.PolicyBundle, error)) (any, error) {
	p := postgres.Publication{By: r.user.ID, Restores: restores}
	version, err := a.store.PublishPolicy(r.Context(), p, func(q *sqlcgen.Queries, version int64) (contracts.SignedBundle, string, error) {
		b, err := build(q, version)
		if err != nil {
			return contracts.SignedBundle{}, "", err
		}
		s, err := policy.Sign(a.keys.Policy.Private(), b)
		return s, a.keys.Policy.ID, err
	})
	if err != nil {
		return nil, err
	}
	return map[string]int64{"version": version}, nil
}

func (a *App) listVersions(r *request) (any, error) {
	versions, err := a.store.PolicyVersions(r.Context())
	return map[string]any{"versions": versions}, err
}

// showVersion says what a version allows, so that people can check it before a rollback.
func (a *App) showVersion(r *request) (any, error) {
	version, err := strconv.ParseInt(r.PathValue("version"), 10, 64)
	if err != nil {
		return nil, postgres.ErrNotFound
	}
	b, c, err := a.openVersion(r.Context(), r.tenant, version)
	if err != nil {
		return nil, err
	}
	type agentView struct {
		ID      contracts.AgentID `json:"id"`
		Slug    string            `json:"slug"`
		Summary *policy.Summary   `json:"summary"`
	}
	agents := []agentView{}
	for _, agent := range b.Agents {
		agents = append(agents, agentView{agent.AgentID, agent.Slug, summary(c, agent.AgentID)})
	}
	return map[string]any{"version": b.Version, "agents": agents}, nil
}
