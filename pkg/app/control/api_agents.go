package control

import (
	"cmp"
	"context"
	"strings"
	"time"

	"github.com/authreins/ztg/internal/auth"
	"github.com/authreins/ztg/internal/auth/login"
	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/internal/store/postgres"
	"github.com/authreins/ztg/pkg/contracts"
)

func (a *App) listAgents(r *request) (any, error) {
	agents, err := a.store.Agents(r.Context())
	return map[string]any{"agents": agents}, err
}

func (a *App) showAgent(r *request) (any, error) {
	return a.agentAnswer(r, r.PathValue("agent"))
}

func (a *App) agentAnswer(r *request, slug string) (any, error) {
	agent, err := a.store.Agent(r.Context(), slug)
	if err != nil {
		return nil, err
	}
	tenant, err := a.store.TenantSlug(r.Context())
	if err != nil {
		return nil, err
	}
	answer := struct {
		postgres.Agent
		// MCPURL is the address for the agent's MCP client.
		MCPURL string `json:"mcp_url"`
		// Tainted is null if Redis does not know.
		Tainted *bool `json:"tainted"`
	}{Agent: agent, MCPURL: a.cfg.GatewayURL + "/t/" + tenant + "/a/" + agent.Slug + "/mcp"}
	ctx, cancel := r.status()
	defer cancel()
	if tainted, err := a.bus.AnyTaint(ctx, r.tenant, agent.ID); err == nil {
		answer.Tainted = &tainted
	}
	return answer, nil
}

// agentFields replace all that can change about an agent. Its slug is part of the address
// that clients use, so it stays.
type agentFields struct {
	Name        string               `json:"name"`
	CallerMode  contracts.CallerMode `json:"caller_mode"`
	Mode        contracts.Mode       `json:"mode"`
	MaxTokenTTL int32                `json:"max_token_ttl_seconds"`
	Packs       []string             `json:"packs"`
	Overrides   string               `json:"overrides_yaml"`
}

func (f agentFields) agent(slug string) (postgres.Agent, error) {
	agent := postgres.Agent{
		Slug: slug, Name: strings.TrimSpace(f.Name), CallerMode: f.CallerMode, Mode: f.Mode,
		MaxTokenTTL: cmp.Or(f.MaxTokenTTL, int32(auth.DefaultTTL/time.Second)), Packs: f.Packs, Overrides: strings.TrimSpace(f.Overrides),
	}
	ttl := time.Duration(agent.MaxTokenTTL) * time.Second
	switch {
	case !policy.ValidSlug(slug):
		return agent, invalid("The slug can have lowercase letters, digits and dashes.")
	case agent.Name == "":
		return agent, invalid("The name is required.")
	case f.CallerMode == 0:
		return agent, invalid("caller_mode is required: single_owner, shared_bot or autonomous.")
	case ttl < auth.MinTTL || ttl > auth.MaxTTL:
		return agent, invalid("Tokens can last from 15 minutes to 90 days.")
	}
	if err := checkText("name", agent.Name, maxName); err != nil {
		return agent, err
	}
	return agent, checkTightening(agent.Overrides, policy.ParseOverrides)
}

// checkTightening checks guardrails or overrides, which may be empty.
func checkTightening(yaml string, parse func([]byte) (*policy.Document, error)) error {
	if yaml == "" {
		return nil
	}
	d, err := parse([]byte(yaml))
	if err == nil {
		err = d.Check()
	}
	if err != nil {
		return invalidPolicy(err)
	}
	return nil
}

func (a *App) createAgent(r *request) (any, error) {
	in, err := decode[struct {
		Slug string `json:"slug"`
		agentFields
	}](r)
	if err != nil {
		return nil, err
	}
	agent, err := in.agent(in.Slug)
	if err != nil {
		return nil, err
	}
	if err := a.store.CreateAgent(r.Context(), agent); err != nil {
		return nil, err
	}
	answer, err := a.agentAnswer(r, agent.Slug)
	return created{answer}, err
}

func (a *App) updateAgent(r *request) (any, error) {
	in, err := decode[agentFields](r)
	if err != nil {
		return nil, err
	}
	agent, err := in.agent(r.PathValue("agent"))
	if err != nil {
		return nil, err
	}
	if err := a.store.UpdateAgent(r.Context(), agent); err != nil {
		return nil, err
	}
	return a.agentAnswer(r, agent.Slug)
}

// clearTaint changes Redis directly, because that is the only place that knows of taints.
func (a *App) clearTaint(r *request) (any, error) {
	agent, err := a.store.Agent(r.Context(), r.PathValue("agent"))
	if err != nil {
		return nil, err
	}
	return nil, a.bus.ClearTaint(r.Context(), r.tenant, agent.ID)
}

func (a *App) listTokens(r *request) (any, error) {
	agent, err := a.store.Agent(r.Context(), r.PathValue("agent"))
	if err != nil {
		return nil, err
	}
	tokens, err := a.store.AgentTokens(r.Context(), agent.ID)
	return map[string]any{"tokens": tokens}, err
}

// mintToken answers with the token, which is not kept and cannot be shown again.
func (a *App) mintToken(r *request) (any, error) {
	in, err := decode[TokenRequest](r)
	if err != nil {
		return nil, err
	}
	t, err := a.newToken(r.Context(), r.tenant, r.PathValue("agent"), in, r.user)
	if err != nil {
		return nil, err
	}
	return created{t}, nil
}

// TokenRequest describes a new agent token.
type TokenRequest struct {
	Name    string            `json:"name"`
	Trigger contracts.Trigger `json:"trigger"`
	// TTL is in seconds. Zero means the default.
	TTL int32 `json:"ttl_seconds"`
	// Human is the person behind a shared bot.
	Human *Human `json:"human"`
}

// Human is somebody for whom a shared bot acts.
type Human = auth.Human

type mintedToken struct {
	postgres.AgentToken
	Token string `json:"token"`
}

// newToken makes a token and records who made it. Without a user, that is ztg-ctl.
func (a *App) newToken(ctx context.Context, id contracts.TenantID, slug string, in TokenRequest, by login.User) (none mintedToken, err error) {
	agent, err := a.store.Agent(ctx, slug)
	if err != nil {
		return none, err
	}
	in.Name = strings.TrimSpace(in.Name)
	if err := checkText("name", in.Name, maxName); err != nil {
		return none, err
	}
	if in.Human != nil {
		for _, s := range append([]string{in.Human.Sub}, in.Human.Groups...) {
			if err := checkText("person or group", s, maxHuman); err != nil {
				return none, err
			}
		}
	}
	switch {
	case in.Trigger == 0:
		return none, invalid("trigger is required: interactive, cron or webhook.")
	case in.Human != nil && agent.CallerMode != contracts.CallerSharedBot:
		return none, invalid("Only a shared bot acts for other people.")
	}
	now := time.Now()
	subject := postgres.ByCLI
	if !by.ID.IsZero() {
		subject = by.ID.String()
	}
	token, tokenID, err := auth.Mint(a.keys.JWT, auth.Grant{
		Tenant: id, Agent: agent.ID, Subject: subject, Human: in.Human, Trigger: in.Trigger,
		TTL: time.Duration(in.TTL) * time.Second, MaxTTL: time.Duration(agent.MaxTokenTTL) * time.Second,
	}, now)
	if err != nil {
		return none, invalid("%s", err)
	}
	d, err := auth.Verify(a.keys.JWT.Public(), token, now, func(contracts.TenantID) (contracts.AgentID, error) { return agent.ID, nil })
	if err != nil {
		return none, err
	}
	t := postgres.AgentToken{ID: tokenID, Name: in.Name, Trigger: in.Trigger, CreatedBy: cmp.Or(by.Email, postgres.ByCLI), CreatedAt: now.UTC(), ExpiresAt: d.ExpiresAt.UTC()}
	if in.Human != nil {
		t.HumanSub, t.HumanGroups = in.Human.Sub, in.Human.Groups
	}
	if err := a.store.AddAgentToken(ctx, agent.ID, by.ID, t); err != nil {
		return none, err
	}
	return mintedToken{t, token}, nil
}

func (a *App) revokeToken(r *request) (any, error) {
	agent, err := a.store.Agent(r.Context(), r.PathValue("agent"))
	if err != nil {
		return nil, err
	}
	token, err := contracts.ParseTokenID(r.PathValue("token"))
	if err != nil {
		return nil, postgres.ErrNotFound
	}
	has, err := a.store.HasAgentToken(r.Context(), agent.ID, token)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, postgres.ErrNotFound
	}
	return nil, a.store.SetKillSwitch(r.Context(), engine.KillSwitch{Target: engine.TargetToken(agent.ID, token), On: true}, r.user.ID, "")
}

func (a *App) listSwitches(r *request) (any, error) {
	active, err := a.store.ActiveSwitches(r.Context())
	if err != nil {
		return nil, err
	}
	ctx, cancel := r.status()
	defer cancel()
	arrived, _ := a.bus.KillSwitches(ctx, r.tenant) // none, if Redis does not answer
	type view struct {
		Scope  string            `json:"scope"`
		Agent  string            `json:"agent,omitempty"`
		Token  contracts.TokenID `json:"token_id,omitzero"`
		Reason string            `json:"reason"`
		Since  time.Time         `json:"since"`
		By     string            `json:"by"`
		// Delivered says that Redis has it. Until then, calls may still go through.
		Delivered bool `json:"delivered"`
	}
	views := []view{}
	for _, s := range active {
		key, err := s.Target.Key()
		if err != nil {
			return nil, err
		}
		views = append(views, view{
			s.Target.Scope, s.Agent, s.Target.Token, s.Reason, s.Since, s.By, arrived[key].On && arrived[key].Version >= s.Version,
		})
	}
	return map[string]any{"kill_switches": views}, nil
}

func (a *App) setSwitch(r *request) (any, error) {
	in, err := decode[struct {
		Scope  string `json:"scope"`
		Agent  string `json:"agent"`
		On     *bool  `json:"on"`
		Reason string `json:"reason"`
	}](r)
	if err != nil {
		return nil, err
	}
	in.Reason = strings.TrimSpace(in.Reason)
	switch {
	case in.On == nil:
		return nil, invalid("on is required.")
	case !*in.On && r.user.Role < contracts.RoleAdmin:
		return nil, forbidden
	}
	if err := checkText("reason", in.Reason, maxReason); err != nil {
		return nil, err
	}
	k := engine.KillSwitch{On: *in.On}
	switch {
	case in.Scope == "tenant" && in.Agent == "":
		k.Target = engine.TargetTenant()
	case in.Scope == "agent":
		agent, err := a.store.Agent(r.Context(), in.Agent)
		if err != nil {
			return nil, err
		}
		k.Target = engine.TargetAgent(agent.ID)
	default:
		return nil, invalid("scope must be tenant, or agent with the agent's slug.")
	}
	a.secrets.Evict(r.tenant)
	return nil, a.store.SetKillSwitch(r.Context(), k, r.user.ID, in.Reason)
}
