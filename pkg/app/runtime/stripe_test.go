package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/internal/proxy"
	"github.com/authreins/ztg/packs"
	"github.com/authreins/ztg/pkg/contracts"
)

// stripeAgent runs a runtime with the starter pack and Stripe's MCP server at the address, and
// returns an agent on it.
func stripeAgent(t *testing.T, address, key string) (*plane, *customer, *mcp.ClientSession) {
	t.Helper()
	p := newPlane(t)
	c := p.customer("acme")
	library, err := packs.Load()
	if err != nil {
		t.Fatal(err)
	}
	profile, err := os.ReadFile("../../../packs/profiles/stripe.yaml")
	if err != nil {
		t.Fatal(err)
	}
	offered, err := proxy.ListTools(t.Context(), proxy.NewClient(true), address, []byte(key))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ZTG_SECRET_STRIPE", key)
	p.publish(c, func(src *policy.Source) {
		con := contracts.Connector{
			Slug: "stripe", Kind: contracts.ConnectorMCP, BaseURL: address, Profile: string(profile),
			Secret: contracts.SecretRef{Provider: contracts.SecretLocalEnv, Name: "ZTG_SECRET_STRIPE"},
		}
		for _, d := range offered {
			con.Tools = append(con.Tools, contracts.ApprovedTool{Name: d.Name, SHA256: d.SHA256})
		}
		src.Connectors = []contracts.Connector{con}
		src.Agents[0].Packs = []*policy.Document{library.Packs["stripe-safe"]}
	})
	cfg := p.config()
	cfg.hold = 200 * time.Millisecond
	address, _ = p.run(cfg)
	p.ready(address)
	return p, c, p.agent(address, c)
}

// stripe calls a tool of the connector "stripe". It returns what plane.call does.
func (p *plane) stripe(s *mcp.ClientSession, tool string, args any) (contracts.DenyStatus, string) {
	p.Helper()
	res, err := s.CallTool(p.Context(), &mcp.CallToolParams{Name: "stripe__" + tool, Arguments: args})
	if err != nil {
		p.Fatal(err)
	}
	said := res.Content[0].(*mcp.TextContent).Text
	var d contracts.GracefulDenyPayload
	if res.IsError && json.Unmarshal([]byte(said), &d) == nil {
		return d.Status, said
	}
	return "", said
}

// settled returns the state of the last tracked call whose arguments have this text.
func (p *plane) settled(c *customer, args string) string {
	p.Helper()
	entries, err := p.rdb.XRevRange(p.Context(), "ztg:audit:stream", "+", "-").Result()
	if err != nil {
		p.Fatal(err)
	}
	for _, m := range entries {
		for _, v := range m.Values {
			text, _ := v.(string)
			var e contracts.AuditEvent
			if json.Unmarshal([]byte(text), &e) == nil && e.TenantID == c.id && e.Reservation != nil && strings.Contains(string(e.RedactedArgs), args) {
				return p.state(c, e.Reservation.ID)
			}
		}
	}
	return "nothing"
}

func refund(parameters map[string]any) map[string]any {
	return map[string]any{"stripe_api_operation_id": "PostRefunds", "parameters": parameters}
}

// TestRefundsOverMCP uses a stand-in that answers as Stripe's MCP server did in December 2026.
func TestRefundsOverMCP(t *testing.T) {
	var refunds atomic.Int32
	server := mcp.NewServer(&mcp.Implementation{Name: "stripe-mcp", Version: "1"}, nil)
	object := map[string]any{"type": "object"}
	server.AddTool(&mcp.Tool{Name: "send_money", InputSchema: object}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		t.Error("money was sent")
		return &mcp.CallToolResult{}, nil
	})
	server.AddTool(&mcp.Tool{Name: "stripe_api_write", InputSchema: object}, func(_ context.Context, in *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var args struct {
			Operation  string         `json:"stripe_api_operation_id"`
			Parameters map[string]any `json:"parameters"`
		}
		if err := json.Unmarshal(in.Params.Arguments, &args); err != nil || args.Operation != "PostRefunds" || args.Parameters["amount"] == nil {
			t.Errorf("Stripe got %s", in.Params.Arguments)
		}
		say := func(failed bool, text string) *mcp.CallToolResult {
			return &mcp.CallToolResult{IsError: failed, Content: []mcp.Content{&mcp.TextContent{Text: text}}}
		}
		switch {
		case args.Parameters["currency"] != nil:
			return say(true, "Stripe API error: Received unknown parameter: currency\n\nUse stripe_api_details."), nil
		case args.Parameters["charge"] == "ch_held":
			return say(false, "NOT DONE YET. A person must approve this at https://dashboard.stripe.com/x"), nil
		}
		refunds.Add(1)
		res := say(false, `{"object":"refund"}`)
		res.StructuredContent = map[string]any{"object": "refund", "amount": args.Parameters["amount"]}
		return res, nil
	})
	stripe := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true}))
	t.Cleanup(stripe.Close)
	p, c, agent := stripeAgent(t, stripe.URL, canary)

	try := func(what string, args any, want contracts.DenyStatus, wantRefunds int32) string {
		t.Helper()
		status, text := p.stripe(agent, "stripe_api_write", args)
		if status != want || refunds.Load() != wantRefunds {
			t.Errorf("%s = %q %s after %d refunds, want %q after %d", what, status, text, refunds.Load(), want, wantRefunds)
		}
		return text
	}
	status, _ := p.stripe(agent, "send_money", nil)
	p.want("sending money", status, contracts.StatusPolicyDenied)
	try("another write", map[string]any{"stripe_api_operation_id": "PostPayouts", "parameters": map[string]any{"amount": 1}}, contracts.StatusPolicyDenied, 0)
	try("a refund of everything", refund(map[string]any{"charge": "ch_1"}), contracts.StatusPolicyDenied, 0)
	try("a small refund", refund(map[string]any{"charge": "ch_1", "amount": 5000}), "", 1)
	p.want("small refund", p.settled(c, `"ch_1"`), "COMMITTED")

	try("a refund with a currency", refund(map[string]any{"charge": "ch_2", "amount": 5000, "currency": "usd"}), "", 1)
	p.want("refund that Stripe refused", p.settled(c, `"ch_2"`), "RELEASED")

	medium := refund(map[string]any{"charge": "ch_3", "amount": 45000})
	try("a medium refund", medium, contracts.StatusPendingApproval, 1)
	p.decide(c, `"charge":"ch_3"`, true)
	try("a medium refund, approved", medium, "", 2)
	p.want("medium refund", p.settled(c, `"ch_3"`), "COMMITTED")

	held := map[string]any{"charge": "ch_held", "amount": 5000}
	if text := try("a refund that Stripe holds", refund(held), "", 2); !strings.Contains(text, "NOT DONE YET") {
		t.Errorf("the agent does not learn that Stripe waits: %s", text)
	}
	p.want("refund that Stripe holds", p.settled(c, `"ch_held"`), "IN_DOUBT")
	try("the same again", refund(held), contracts.StatusInDoubtConflict, 2)
	again := refund(held)
	again["human_confirmation"] = map[string]any{"approval_token": "approval_1"}
	try("the same with Stripe's token", again, contracts.StatusPolicyDenied, 2)

	// 50 + 450 + 50 dollars are used, and the refused refund is not.
	large := refund(map[string]any{"charge": "ch_4", "amount": 45001})
	try("more than the day's rest", large, contracts.StatusQuotaExceeded, 2)
	large["parameters"].(map[string]any)["amount"] = 45000
	try("the day's rest", large, contracts.StatusPendingApproval, 2)
	if text := p.log.String(); strings.Contains(text, "canary") {
		t.Error("the log shows the key")
	}
}

// TestStripeSandbox makes a payment of 20 USD in a Stripe sandbox and refunds a part of it through
// the runtime. It needs a sandbox key in ZTG_TEST_STRIPE_KEY. Use an agent key to see what Stripe
// answers when it wants to approve the refund itself: the test fails then and shows the answer.
func TestStripeSandbox(t *testing.T) {
	key := os.Getenv("ZTG_TEST_STRIPE_KEY")
	if key == "" {
		t.Skip("ZTG_TEST_STRIPE_KEY is not set")
	}
	if !strings.Contains(key, "_test_") {
		t.Fatal("this is not the key of a sandbox")
	}
	form := url.Values{
		"amount": {"2000"}, "currency": {"usd"}, "payment_method": {"pm_card_visa"}, "confirm": {"true"},
		"automatic_payment_methods[enabled]": {"true"}, "automatic_payment_methods[allow_redirects]": {"never"},
	}
	r, err := http.NewRequestWithContext(t.Context(), "POST", "https://api.stripe.com/v1/payment_intents", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+key)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	var payment struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &payment); err != nil || payment.Status != "succeeded" {
		t.Fatalf("no payment to refund: %s", body)
	}

	p, c, agent := stripeAgent(t, "https://mcp.stripe.com", key)
	status, _ := p.stripe(agent, "stripe_api_write", refund(map[string]any{"payment_intent": payment.ID}))
	p.want("a refund without an amount", status, contracts.StatusPolicyDenied)
	for amount, want := range map[int]string{100: "COMMITTED", 3000: "RELEASED"} {
		status, text := p.stripe(agent, "stripe_api_write", refund(map[string]any{"payment_intent": payment.ID, "amount": amount}))
		state := p.settled(c, fmt.Sprintf(`"amount":%d,`, amount))
		if status != "" || state != want {
			t.Errorf("a refund of %d = %q, %s, want %s: %s", amount, status, state, want, text)
		}
	}
}
