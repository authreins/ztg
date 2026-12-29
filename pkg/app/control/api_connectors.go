package control

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/authreins/ztg/internal/audit"
	"github.com/authreins/ztg/internal/httpjson"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/internal/proxy"
	"github.com/authreins/ztg/internal/secrets"
	"github.com/authreins/ztg/internal/store/postgres"
	"github.com/authreins/ztg/pkg/contracts"
)

const maxAddress = 1000

type connectorView struct {
	Slug    string                  `json:"slug"`
	Kind    contracts.ConnectorKind `json:"kind"`
	BaseURL string                  `json:"base_url"`
	Profile string                  `json:"profile,omitempty"`
	Secret  secretFields            `json:"secret"`
	// Tools counts the tools in each state.
	Tools     map[policy.ToolState]int `json:"tools"`
	CreatedAt time.Time                `json:"created_at"`
	UpdatedAt time.Time                `json:"updated_at"`
}

// secretFields say where a secret is. The secret itself never passes through here.
type secretFields struct {
	Provider contracts.SecretProvider `json:"provider"`
	Name     string                   `json:"name,omitempty"`
	RoleARN  string                   `json:"role_arn,omitempty"`
}

func viewConnector(c postgres.Connector) connectorView {
	v := connectorView{
		Slug: c.Slug, Kind: c.Kind, BaseURL: c.BaseURL, Profile: c.Profile, Tools: map[policy.ToolState]int{}, CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt,
		Secret: secretFields{c.Secret.Provider, c.Secret.Name, c.Secret.RoleARN},
	}
	for _, t := range c.Lockfile.Tools {
		v.Tools[t.State()]++
	}
	return v
}

func (a *App) listConnectors(r *request) (any, error) {
	all, err := a.store.Connectors(r.Context())
	if err != nil {
		return nil, err
	}
	// AWS roles must ask for the external ID. It is no secret.
	external, err := a.store.ExternalID(r.Context())
	if err != nil {
		return nil, err
	}
	views := []connectorView{}
	for _, c := range all {
		views = append(views, viewConnector(c))
	}
	return map[string]any{"connectors": views, "aws_external_id": external}, nil
}

func (a *App) showConnector(r *request) (any, error) {
	return a.connectorAnswer(r, r.PathValue("connector"))
}

func (a *App) connectorAnswer(r *request, slug string) (any, error) {
	c, err := a.store.Connector(r.Context(), slug)
	if err != nil {
		return nil, err
	}
	_, profile, err := a.profile(r, c.Profile)
	if err != nil {
		return nil, err
	}
	type toolView struct {
		policy.LockedTool
		State policy.ToolState `json:"state"`
		// Known, ActionClass and Untrusted are what the Connector Profile says.
		Known       bool   `json:"known"`
		ActionClass string `json:"action_class"`
		Untrusted   bool   `json:"untrusted"`
	}
	tools := []toolView{}
	for _, t := range c.Lockfile.Tools {
		op := profile.Operation(t.Name)
		tools = append(tools, toolView{t, t.State(), profile.Knows(t.Name), op.ActionClass, op.Untrusted})
	}
	return struct {
		connectorView
		List []toolView `json:"tool_list"`
	}{viewConnector(c), tools}, nil
}

// connectorFields replace all that can change about a connector.
type connectorFields struct {
	BaseURL string       `json:"base_url"`
	Profile string       `json:"profile"`
	Secret  secretFields `json:"secret"`
}

// connector checks the fields. Its errors never repeat them, because people paste keys.
func (a *App) connector(r *request, slug string, kind contracts.ConnectorKind, f connectorFields) (postgres.Connector, error) {
	c := postgres.Connector{
		Slug: slug, Kind: kind, BaseURL: strings.TrimSpace(f.BaseURL), Profile: f.Profile,
		Secret: contracts.SecretRef{Provider: f.Secret.Provider, Name: f.Secret.Name, RoleARN: f.Secret.RoleARN},
	}
	if err := checkText("address", c.BaseURL, maxAddress); err != nil {
		return c, err
	}
	if err := proxy.CheckURL(c.BaseURL, a.cfg.AllowPrivateUpstreams); err != nil {
		return c, invalid("%s.", sentence(err))
	}
	if audit.RedactString(c.BaseURL) != c.BaseURL {
		return c, invalid("The address seems to hold a key. ZTG never stores keys: enter where the key is instead.")
	}
	if err := secrets.CheckRef(c.Secret); err != nil {
		return c, invalid("%s.", sentence(err))
	}
	if a.secrets[c.Secret.Provider] == nil {
		return c, invalid("This gateway cannot read secrets from there.")
	}
	source, p, err := a.profile(r, c.Profile)
	switch {
	case err != nil:
		return c, err
	case c.Profile != "" && source == "":
		return c, invalid("There is no Connector Profile with this name.")
	case p != nil && p.Kind != kind:
		return c, invalid("The Connector Profile is for another kind of connector.")
	}
	return c, nil
}

func sentence(err error) string {
	s := err.Error()
	return strings.ToUpper(s[:1]) + s[1:]
}

func (a *App) createConnector(r *request) (any, error) {
	in, err := decode[struct {
		Slug string                  `json:"slug"`
		Kind contracts.ConnectorKind `json:"kind"`
		connectorFields
	}](r)
	if err != nil {
		return nil, err
	}
	switch {
	case !policy.ValidSlug(in.Slug):
		return nil, invalid("The slug can have lowercase letters, digits and dashes, and at most 63 of them.")
	case in.Kind == 0:
		return nil, invalid("kind is required: mcp or openapi.")
	}
	c, err := a.connector(r, in.Slug, in.Kind, in.connectorFields)
	if err != nil {
		return nil, err
	}
	if err := a.store.CreateConnector(r.Context(), c); err != nil {
		return nil, err
	}
	answer, err := a.connectorAnswer(r, in.Slug)
	return created{answer}, err
}

func (a *App) updateConnector(r *request) (any, error) {
	in, err := decode[connectorFields](r)
	if err != nil {
		return nil, err
	}
	old, err := a.store.Connector(r.Context(), r.PathValue("connector"))
	if err != nil {
		return nil, err
	}
	c, err := a.connector(r, old.Slug, old.Kind, in)
	if err != nil {
		return nil, err
	}
	if err := a.store.UpdateConnector(r.Context(), c); err != nil {
		return nil, err
	}
	a.secrets.Evict(r.tenant)
	return a.connectorAnswer(r, c.Slug)
}

func (a *App) deleteConnector(r *request) (any, error) {
	err := a.store.DeleteConnector(r.Context(), r.PathValue("connector"))
	a.secrets.Evict(r.tenant)
	return nil, err
}

// refreshConnector asks the upstream for its tools. New and changed ones are quarantined.
func (a *App) refreshConnector(r *request) (any, error) {
	c, err := a.store.Connector(r.Context(), r.PathValue("connector"))
	if err != nil {
		return nil, err
	}
	var offered []policy.Definition
	if c.Kind == contracts.ConnectorMCP {
		offered, err = a.listTools(r, c)
	} else {
		var p *policy.Profile
		if _, p, err = a.profile(r, c.Profile); err == nil && p == nil {
			err = invalid("A REST API has no list of tools, so its connector needs a Connector Profile first.")
		}
		if err == nil {
			offered, err = p.Offers()
		}
	}
	if err != nil {
		return nil, err
	}
	if err := a.store.ChangeLockfile(r.Context(), c.Slug, c.BaseURL, func(l *policy.Lockfile) error {
		if err := l.Offer(offered); err != nil {
			return invalid("%s.", sentence(err))
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return a.connectorAnswer(r, c.Slug)
}

func (a *App) listTools(r *request, c postgres.Connector) ([]policy.Definition, error) {
	if c.Secret.Provider == contracts.SecretAWS {
		external, err := a.store.ExternalID(r.Context())
		if err != nil {
			return nil, err
		}
		c.Secret.ExternalID = external
	}
	secret, err := a.secrets.Resolve(r.Context(), r.tenant, c.Secret)
	defer clear(secret)
	if err != nil {
		a.log.WarnContext(r.Context(), "secret_failed", "connector", c.Slug, "error", err)
		return nil, &httpjson.Problem{Status: http.StatusBadGateway, Code: "SECRET_UNAVAILABLE", Message: "The secret cannot be read: " + err.Error()}
	}
	tools, err := proxy.ListTools(r.Context(), a.upstream, c.BaseURL, secret)
	if e, ok := errors.AsType[*proxy.UpstreamError](err); ok {
		a.log.WarnContext(r.Context(), "upstream_failed", "connector", c.Slug, "error", e)
		return nil, &httpjson.Problem{Status: http.StatusBadGateway, Code: "UPSTREAM_FAILED", Message: e.Message}
	}
	return tools, err
}

// approveTools changes the lockfile. Like all of the draft, it takes effect when the policy is
// published. An approval must name the hash of the definition that the user has seen.
func (a *App) approveTools(r *request) (any, error) {
	in, err := decode[struct {
		Approve []struct {
			Name   string `json:"name"`
			SHA256 string `json:"sha256"`
		} `json:"approve"`
		Quarantine []string `json:"quarantine"`
	}](r)
	if err != nil {
		return nil, err
	}
	c, err := a.store.Connector(r.Context(), r.PathValue("connector"))
	if err != nil {
		return nil, err
	}
	if len(in.Approve)+len(in.Quarantine) == 0 {
		return nil, invalid("Name at least one tool under approve or quarantine.")
	}
	if err := a.store.ChangeLockfile(r.Context(), c.Slug, c.BaseURL, func(l *policy.Lockfile) error {
		for _, t := range in.Approve {
			if slices.Contains(in.Quarantine, t.Name) {
				return invalid("A tool can be either approved or quarantined.")
			}
			if err := l.Approve(t.Name, t.SHA256, r.user.Email, time.Now().UTC()); err != nil {
				return err
			}
		}
		for _, name := range in.Quarantine {
			l.Quarantine(name)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return a.connectorAnswer(r, c.Slug)
}

// draftConnector turns what the user says about the tools into a Connector Profile and a
// Policy Pack. It saves neither: the user checks them first.
func (a *App) draftConnector(r *request) (any, error) {
	in, err := decode[struct {
		Tools []policy.ToolChoice `json:"tools"`
	}](r)
	if err != nil {
		return nil, err
	}
	c, err := a.store.Connector(r.Context(), r.PathValue("connector"))
	if err != nil {
		return nil, err
	}
	for _, t := range in.Tools {
		if c.Kind == contracts.ConnectorMCP && c.Lockfile.Tool(t.Tool) == nil {
			return nil, invalid("The connector has no tool %.40q.", t.Tool)
		}
	}
	name := c.Slug
	if a.library.Profiles[name] != nil {
		name += "-own"
	}
	profile, pack, err := policy.DraftConnector(c.Slug, name, c.Kind, in.Tools)
	if err != nil {
		return nil, invalidPolicy(err)
	}
	return map[string]string{"profile_yaml": profile, "pack_yaml": pack}, nil
}

type profileView struct {
	Name   string                  `json:"name"`
	Kind   contracts.ConnectorKind `json:"kind"`
	Source string                  `json:"source_yaml"`
	// BuiltIn profiles come with ZTG and cannot be changed.
	BuiltIn bool `json:"built_in"`
}

// profile finds one of the tenant's own profiles or a built-in one. Without a name, or if
// there is none, it returns nothing.
func (a *App) profile(r *request, name string) (source string, p *policy.Profile, err error) {
	if name == "" {
		return "", nil, nil
	}
	own, err := a.store.Profile(r.Context(), name)
	switch {
	case errors.Is(err, postgres.ErrNotFound):
		return string(a.library.ProfileSources[name]), a.library.Profiles[name], nil
	case err != nil:
		return "", nil, err
	}
	if p, err = policy.ParseProfile([]byte(own.Source)); err != nil {
		return "", nil, invalidPolicy(err)
	}
	return own.Source, p, nil
}

func (a *App) listProfiles(r *request) (any, error) {
	own, err := a.store.Profiles(r.Context())
	if err != nil {
		return nil, err
	}
	views := []profileView{}
	for name, p := range a.library.Profiles {
		views = append(views, profileView{name, p.Kind, string(a.library.ProfileSources[name]), true})
	}
	for _, o := range own {
		p, err := policy.ParseProfile([]byte(o.Source))
		if err != nil {
			return nil, invalidPolicy(err)
		}
		views = append(views, profileView{o.Name, p.Kind, o.Source, false})
	}
	slices.SortFunc(views, func(a, b profileView) int { return strings.Compare(a.Name, b.Name) })
	return map[string]any{"profiles": views}, nil
}

func (a *App) showProfile(r *request) (any, error) {
	name := r.PathValue("profile")
	source, p, err := a.profile(r, name)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, postgres.ErrNotFound
	}
	return profileView{name, p.Kind, source, a.library.Profiles[name] != nil}, nil
}

// saveProfile adds or replaces one of the tenant's own profiles.
func (a *App) saveProfile(r *request) (any, error) {
	in, err := decode[struct {
		Source string `json:"source_yaml"`
	}](r)
	if err != nil {
		return nil, err
	}
	p, err := policy.ParseProfile([]byte(in.Source))
	switch {
	case err != nil:
		return nil, invalidPolicy(err)
	case p.Name != r.PathValue("profile"):
		return nil, invalid("The name in the profile must be the one in the address.")
	case a.library.Profiles[p.Name] != nil:
		return nil, invalid("This profile comes with ZTG and cannot be changed. Save yours under another name.")
	}
	if err := a.store.SaveProfile(r.Context(), p.Name, in.Source); err != nil {
		return nil, err
	}
	return a.showProfile(r)
}

func (a *App) deleteProfile(r *request) (any, error) {
	return nil, a.store.DeleteProfile(r.Context(), r.PathValue("profile"))
}
