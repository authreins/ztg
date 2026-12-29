package control

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/authreins/ztg/internal/auth"
	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

// TestCommands runs what ztg-ctl does on the server, without a console user.
func TestCommands(t *testing.T) {
	c := newConsole(idleGateway(t))
	c.ok("PUT", "profiles/shop", body{"source_yaml": shopProfile})
	c.connect("shop", "shop")
	c.ok("POST", "packs", body{"source_yaml": payPack})
	made := c.ok("POST", "agents", body{"slug": "bot", "name": "bot", "caller_mode": "shared_bot", "packs": []string{"p"}})
	agent, err := contracts.ParseAgentID(made["id"].(string))
	if err != nil {
		t.Fatal(err)
	}

	token, expires, err := MintToken(t.Context(), c.cfg, "bot", TokenRequest{Name: "server", Trigger: contracts.TriggerCron, TTL: 1800, Human: &Human{Sub: "ann", Groups: []string{"ops"}}})
	if err != nil {
		t.Fatal(err)
	}
	d, err := auth.Verify(c.app.keys.JWT.Public(), token, time.Now(), func(contracts.TenantID) (contracts.AgentID, error) { return agent, nil })
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(expires); d.Tenant != c.id || d.Subject != "ztg-ctl" || d.Human == nil || d.Human.Sub != "ann" || d.Trigger != contracts.TriggerCron || !d.ExpiresAt.Equal(expires) || left > 30*time.Minute || left < 29*time.Minute {
		t.Errorf("token = %+v until %s", d, expires)
	}
	byUser := c.ok("POST", "agents/bot/tokens", body{"name": "console", "trigger": "cron"})
	listed := c.ok("GET", "agents/bot/tokens", nil)
	for i := range 2 {
		name := map[any]string{"server": "ztg-ctl", "console": "admin@example.com"}[field(listed, "tokens", i, "name")]
		c.want("the creator", field(listed, "tokens", i, "created_by"), name)
	}
	c.want("the creator at once", byUser["created_by"], "admin@example.com")
	c.ok("POST", "agents/bot/tokens/"+d.ID.String()+"/revoke", body{})
	if n := c.query("SELECT count(*)::text FROM revocations WHERE token_id = $1", d.ID.String()); n != "1" {
		t.Error("the token cannot be revoked")
	}

	call := SimulatedCall{Agent: "bot", Connector: "shop", Tool: "buy", Args: json.RawMessage(`{"n": 1}`), Trigger: contracts.TriggerInteractive}
	answer, err := Simulate(t.Context(), c.cfg, call)
	if err != nil {
		t.Fatal(err)
	}
	var got body
	if err := json.Unmarshal(answer, &got); err != nil {
		t.Fatal(err)
	}
	c.want("the same answer as the API", got, c.ok("POST", "policy/simulate", body{"agent": "bot", "connector": "shop", "tool": "buy", "args": body{"n": 1}, "trigger": "interactive"}))
	c.want("the decision", field(got, "draft", "decision"), "ALLOW")

	// The messages are for people.
	_, _, noTrigger := MintToken(t.Context(), c.cfg, "bot", TokenRequest{})
	_, _, noAgent := MintToken(t.Context(), c.cfg, "nobody", TokenRequest{Trigger: contracts.TriggerCron})
	call.Args = json.RawMessage(`{"a": 1, "a": 2}`)
	_, twice := Simulate(t.Context(), c.cfg, call)
	for want, err := range map[string]error{"trigger is required: interactive, cron or webhook.": noTrigger, "not found": noAgent, "args must be a JSON object, with whole numbers of at most 64 bits.": twice} {
		if err == nil || err.Error() != want {
			t.Errorf("err = %v, want %s", err, want)
		}
	}
}

// TestCommandsBeforeTheFirstStart must not create anything.
func TestCommandsBeforeTheFirstStart(t *testing.T) {
	cfg := newConfig(t)
	start(t, cfg, ext.ControlHooks{Auth: fakeProvider{}}) // creates no tenant
	if _, err := Simulate(t.Context(), cfg, SimulatedCall{}); err == nil || !strings.Contains(err.Error(), "start ztg-control first") {
		t.Errorf("err = %v", err)
	}
}
