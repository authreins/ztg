package runtime

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/packs"
	"github.com/authreins/ztg/pkg/contracts"
)

// starters is a runtime with the starter packs, and stand-ins for the vendors.
type starters struct {
	*plane
	c     *customer
	url   string
	token string
	// take returns what the vendors got since the last time.
	take func() []string
	// answer sets the status of the vendors' answers.
	answer func(int)
}

func newStarters(t *testing.T, hold time.Duration) *starters {
	t.Helper()
	p := newPlane(t)
	c := p.customer("acme")
	var mu sync.Mutex
	var got []string
	status := 200
	vendor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		user, password, _ := r.BasicAuth()
		got = append(got, strings.Join([]string{
			r.Method, r.RequestURI, string(body), r.Header.Get("Authorization"), user, password, r.Header.Get("Apca-Api-Key-Id"), r.Header.Get("Apca-Api-Secret-Key"), r.Header.Get("Idempotency-Key"),
		}, "|"))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"id":"1","account_sid":"AC0123456789abcdef0123456789abcdef"}`)
	}))
	t.Cleanup(vendor.Close)
	take := func() []string {
		mu.Lock()
		defer mu.Unlock()
		all := got
		got = nil
		return all
	}
	answer := func(with int) { mu.Lock(); defer mu.Unlock(); status = with }

	library, err := packs.Load()
	if err != nil {
		t.Fatal(err)
	}
	p.publish(c, func(src *policy.Source) {
		src.Connectors, src.Agents[0].Packs = nil, nil
		for _, name := range []string{"stripe-api", "alpaca", "twilio"} {
			text, err := os.ReadFile("../../../packs/profiles/" + name + ".yaml")
			if err != nil {
				t.Fatal(err)
			}
			offers, err := library.Profiles[name].Offers()
			if err != nil {
				t.Fatal(err)
			}
			variable := "ZTG_SECRET_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
			con := contracts.Connector{Slug: name, Kind: contracts.ConnectorOpenAPI, BaseURL: vendor.URL, Secret: contracts.SecretRef{Provider: contracts.SecretLocalEnv, Name: variable}, Profile: string(text)}
			for _, d := range offers {
				con.Tools = append(con.Tools, contracts.ApprovedTool{Name: d.Name, SHA256: d.SHA256})
			}
			src.Connectors = append(src.Connectors, con)
		}
		for _, name := range []string{"stripe-safe", "alpaca-defensive", "twilio-anti-fraud"} {
			src.Agents[0].Packs = append(src.Agents[0].Packs, library.Packs[name])
		}
	})
	t.Setenv("ZTG_SECRET_STRIPE_API", canary)
	t.Setenv("ZTG_SECRET_ALPACA", "PK0123456789:canary-alpaca")
	t.Setenv("ZTG_SECRET_TWILIO", "AC0123456789abcdef0123456789abcdef:canary-twilio")

	cfg := p.config()
	cfg.hold = hold
	url, _ := p.run(cfg)
	p.ready(url)
	token, _ := p.token(c)
	return &starters{p, c, url, token, take, answer}
}

// send returns the status, the header Ztg-Status and the body. The status is 0 if ctx ended.
func (s *starters) send(ctx context.Context, method, path, body string, header ...string) (int, contracts.DenyStatus, string) {
	s.Helper()
	r, err := http.NewRequestWithContext(ctx, method, s.url+"/t/acme/a/bot/http/"+path, strings.NewReader(body))
	if err != nil {
		s.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+s.token)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if strings.HasPrefix(body, "{") {
		r.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	res, err := http.DefaultClient.Do(r)
	if ctx.Err() != nil {
		return 0, "", ""
	}
	if err != nil {
		s.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	data, _ := io.ReadAll(res.Body)
	return res.StatusCode, contracts.DenyStatus(res.Header.Get("Ztg-Status")), string(data)
}

// TestApprovalWhileTheClientLeaves lets the approval and the end of the connection race. A refund
// is sent once or not at all, and its budget is never lost.
func TestApprovalWhileTheClientLeaves(t *testing.T) {
	s := newStarters(t, 45*time.Second)
	const calls = 16
	refund := func(i int) string { return fmt.Sprintf("charge=ch_%d&amount=5001&currency=usd", 100+i) }
	var clients sync.WaitGroup
	var leave [calls]context.CancelFunc
	for i := range calls {
		ctx, cancel := context.WithCancel(t.Context())
		leave[i] = cancel
		clients.Go(func() { s.send(ctx, "POST", "stripe-api/v1/refunds", refund(i)) })
	}
	var asked [calls]contracts.AuditEvent
	for i := range calls {
		asked[i] = s.asked(s.c, fmt.Sprintf(`"charge":"ch_%d"`, 100+i))
	}
	for i, e := range asked {
		clients.Go(func() { time.Sleep(time.Duration(i-4) * time.Millisecond); leave[i]() })
		s.plane.answer(s.c, e, true)
	}
	clients.Wait()
	time.Sleep(500 * time.Millisecond) // for the runtime to finish the calls without a client
	sent := strings.Join(s.take(), " ")
	seen := map[string]int{}
	for i, e := range asked {
		n, state := strings.Count(sent, fmt.Sprintf("charge=ch_%d&", 100+i)), s.state(s.c, e.Reservation.ID)
		seen[state]++
		switch {
		case n == 1 && state == "COMMITTED", n == 0 && state == "RELEASED": // done, or given back
		case n == 0 && state == "RESERVED": // waits for the next call
			code, _, _ := s.send(t.Context(), "POST", "stripe-api/v1/refunds", refund(i))
			s.want("the same refund again", []any{code, len(s.take()), s.state(s.c, e.Reservation.ID)}, []any{200, 1, "COMMITTED"})
		default:
			t.Errorf("refund %d was sent %d times and is %s", i, n, state)
		}
	}
	t.Logf("right after the race: %v", seen)
}

// TestStarterPacksOverHTTP makes the calls of the starter packs as an agent would.
func TestStarterPacksOverHTTP(t *testing.T) {
	s := newStarters(t, 200*time.Millisecond)
	p, c, take, answer := s.plane, s.c, s.take, s.answer
	send := func(method, path, body string, header ...string) (int, contracts.DenyStatus, string) {
		t.Helper()
		return s.send(t.Context(), method, path, body, header...)
	}
	try := func(what string, method, path, body string, wantCode int, want contracts.DenyStatus, header ...string) {
		t.Helper()
		code, status, text := send(method, path, body, header...)
		if code != wantCode || status != want {
			t.Errorf("%s = %d %q %s, want %d %q", what, code, status, text, wantCode, want)
		}
	}

	// Stripe: forms, a bearer token, and a key in a header that makes a repetition safe.
	try("invoices", "GET", "stripe-api/v1/invoices?limit=3", "", 200, "")
	p.want("sent", take(), []string{"GET|/v1/invoices?limit=3||Bearer " + canary + "|||||"})
	const refund = "charge=ch_1&amount=4999&currency=usd&metadata[order]=6"
	answer(500)
	try("refund that fails", "POST", "stripe-api/v1/refunds", refund, 500, "")
	answer(200)
	try("the same again", "POST", "stripe-api/v1/refunds", refund, 200, "")
	sent := take()
	if len(sent) != 2 || sent[0] != sent[1] || !strings.HasPrefix(sent[0], "POST|/v1/refunds|charge=ch_1&amount=4999&currency=usd&metadata%5Border%5D=6|Bearer ") || !strings.Contains(sent[0], "|ztg_res_") {
		t.Errorf("a repeated refund was sent as %q", sent)
	}
	try("large refund", "POST", "stripe-api/v1/refunds", "charge=ch_1&amount=50001&currency=usd", 403, contracts.StatusPolicyDenied)
	try("refund in two parts", "POST", "stripe-api/v1/refunds?amount=1", "charge=ch_1&amount=50001&currency=usd", 400, contracts.StatusInvalidArguments)
	try("refund to an address", "POST", "stripe-api/v1/refunds", "charge=ch_1&amount=1&currency=usd&instructions_email=a@b.c", 403, contracts.StatusPolicyDenied)
	try("payout", "POST", "stripe-api/v1/payouts", "amount=1&currency=usd", 403, contracts.StatusPolicyDenied)
	const small = "charge=ch_9&amount=1&currency=usd"
	try("refund for another account", "POST", "stripe-api/v1/refunds", small, 400, contracts.StatusInvalidArguments, "Stripe-Account", "acct_1")
	try("refund in another context", "POST", "stripe-api/v1/refunds", small, 400, contracts.StatusInvalidArguments, "Stripe-Context", "acct_1")
	try("invoices of another account", "GET", "stripe-api/v1/invoices", "", 400, contracts.StatusInvalidArguments, "Stripe-Account", "acct_1")
	try("search", "GET", "stripe-api/v1/invoices/search?query=x", "", 403, contracts.StatusPolicyDenied)
	try("payout by another path", "POST", "stripe-api/v1/refunds/%2E%2E%2Fpayouts", "amount=1&currency=usd", 403, contracts.StatusPolicyDenied)
	try("charge", "POST", "stripe-api/v1/charges", "amount=1&currency=usd", 403, contracts.StatusPolicyDenied)
	p.want("sent", len(take()), 0)
	try("as Stripe's own library", "POST", "stripe-api/v1/refunds", small, 200, "", "Stripe-Version", "2026-06-24", "X-Stripe-Client-User-Agent", "{}", "Idempotency-Key", "x")
	p.want("sent", len(take()), 1)
	const medium = "charge=ch_2&amount=5001&currency=usd"
	try("medium refund", "POST", "stripe-api/v1/refunds", medium, 403, contracts.StatusPendingApproval)
	p.want("sent before the approval", len(take()), 0)
	p.decide(c, `"charge":"ch_2"`, true)
	try("medium refund, approved", "POST", "stripe-api/v1/refunds", medium, 200, "")
	p.want("sent after the approval", len(take()), 1)
	try("medium refund once more", "POST", "stripe-api/v1/refunds", medium, 403, contracts.StatusPendingApproval)

	// Alpaca: JSON, a key in two headers, and an order ID that makes nothing safe.
	order := func(qty int) string {
		return fmt.Sprintf(`{"symbol":"AAPL","qty":"%d","side":"buy","type":"limit","time_in_force":"day","limit_price":"10"}`, qty)
	}
	take()
	try("order", "POST", "alpaca/v2/orders", order(1), 200, "")
	sent = take()
	if len(sent) != 1 || !strings.HasPrefix(sent[0], `POST|/v2/orders|{"client_order_id":"ztg_res_`) || !strings.HasSuffix(sent[0], "||||PK0123456789|canary-alpaca|") {
		t.Errorf("an order was sent as %q", sent)
	}
	answer(504)
	try("order that hangs", "POST", "alpaca/v2/orders", order(2), 504, "")
	answer(200)
	try("the same order", "POST", "alpaca/v2/orders", order(2), 409, contracts.StatusInDoubtConflict)
	try("own order ID", "POST", "alpaca/v2/orders", strings.Replace(order(3), "{", `{"client_order_id":"x",`, 1), 403, contracts.StatusPolicyDenied)
	try("market order", "POST", "alpaca/v2/orders", strings.Replace(order(3), "limit", "market", 1), 403, contracts.StatusPolicyDenied)
	try("cancel an order", "DELETE", "alpaca/v2/orders/61e69015-8549-4bfd-b9c3-01e75843f47d", "", 200, "")
	try("cancel all orders", "DELETE", "alpaca/v2/orders", "", 403, contracts.StatusPolicyDenied)
	p.want("sent", len(take()), 2)

	// Twilio: forms and a user with a password. It repeats the user in every answer.
	const messages = "twilio/2010-04-01/Accounts/AC0123456789abcdef0123456789abcdef/Messages.json"
	try("text", "POST", messages, "To=%2B12025550123&From=%2B12025550100&Body=hi", 200, "")
	sent = take()
	if len(sent) != 1 || !strings.HasPrefix(sent[0], "POST|/2010-04-01/Accounts/AC0123456789abcdef0123456789abcdef/Messages.json|To=%2B12025550123&From=%2B12025550100&Body=hi|Basic ") || !strings.HasSuffix(sent[0], "|AC0123456789abcdef0123456789abcdef|canary-twilio|||") {
		t.Errorf("a text was sent as %q", sent)
	}
	try("text to Jamaica", "POST", messages, "To=%2B18765550123&From=%2B12025550100&Body=hi", 403, contracts.StatusPolicyDenied)
	try("two receivers", "POST", messages, "To=%2B12025550123&to=%2B18765550123&Body=hi", 400, contracts.StatusInvalidArguments)
	p.want("sent", len(take()), 0)
	// Messages are written by outsiders, so from here on a text needs approval.
	try("read texts", "GET", messages, "", 200, "")
	try("text after that", "POST", messages, "To=%2B12025550123&From=%2B12025550100&Body=ho", 403, contracts.StatusPendingApproval)
	p.want("sent", len(take()), 1)

	p.killSwitch(c, engine.TargetAgent(c.agent), true)
	p.eventually("the kill-switch arrives", func() bool {
		_, status, _ := send("GET", "stripe-api/v1/invoices", "")
		return status == contracts.StatusAgentRevoked
	})
	if text := p.redacted(c); !strings.Contains(text, "unlisted_route") || strings.Contains(text, "canary") {
		t.Errorf("audited %s", text)
	}
	if !slices.Contains(strings.Split(p.log.String(), " "), "msg=listening") || strings.Contains(p.log.String(), "canary") {
		t.Error("the log is empty or shows a key")
	}
}
