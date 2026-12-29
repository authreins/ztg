package redis

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/pkg/contracts"
)

var (
	policyKey = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	policyPub = policyKey.Public().(ed25519.PublicKey)
)

// bundle signs a policy. Different slugs make different policies.
func (f *fixture) bundle(version int64, lease time.Duration, slug string) contracts.SignedBundle {
	f.Helper()
	b, err := policy.Build(policy.Source{TenantID: f.tenant, TenantSlug: "acme", Version: version, IssuedAt: f.clock, Lease: lease, Agents: []policy.AgentSource{
		{ID: f.agent, Slug: slug, CallerMode: contracts.CallerAutonomous},
	}})
	if err != nil {
		f.Fatal(err)
	}
	s, err := policy.Sign(policyKey, b)
	if err != nil {
		f.Fatal(err)
	}
	return s
}

func (f *fixture) follow(stream string) *Follower {
	f.Helper()
	r, err := f.q.Follow(f.Context(), stream)
	if err != nil {
		f.Fatal(err)
	}
	return r
}

func (f *fixture) next(r *Follower) []Change {
	f.Helper()
	changes, err := r.Next(f.Context(), 10*time.Millisecond)
	if err != nil {
		f.Fatal(err)
	}
	return changes
}

func TestPublishBundle(t *testing.T) {
	f := setup(t)
	if _, err := f.q.LatestBundle(t.Context(), f.tenant); !errors.Is(err, policy.ErrNoBundle) {
		t.Errorf("LatestBundle = %v, want ErrNoBundle", err)
	}
	r := f.follow(PolicyStream)
	holder := policy.NewHolder(f.tenant, policyPub)
	first := f.bundle(5, time.Hour, "a")
	for _, tt := range []struct {
		name      string
		bundle    contracts.SignedBundle
		installed bool // it is the latest now
		announced bool
		fails     bool
	}{
		{"first", first, true, true, false},
		{"the same again", first, true, true, false}, // the relay stopped before announcing it
		{"longer lease", f.bundle(5, 2*time.Hour, "a"), true, true, false},
		{"shorter lease", first, false, true, false},
		{"another policy with this version", f.bundle(5, 3*time.Hour, "b"), false, false, true},
		{"older version", f.bundle(4, 9*time.Hour, "b"), false, false, false},
		{"newer version with a shorter lease", f.bundle(6, time.Minute, "b"), true, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := f.q.PublishBundle(t.Context(), policyPub, f.tenant, tt.bundle); (err != nil) != tt.fails {
				t.Errorf("PublishBundle = %v", err)
			}
			got, err := f.q.LatestBundle(t.Context(), f.tenant)
			if err != nil || (string(got.Payload) == string(tt.bundle.Payload)) != tt.installed {
				t.Errorf("latest = %s, %v; want this one = %t", got.Payload, err, tt.installed)
			}
			// The runtime's own rule must agree with the script about every bundle.
			if err := holder.Accept(got); err != nil && !errors.Is(err, policy.ErrStaleBundle) {
				t.Errorf("Accept = %v", err)
			}
			if err := holder.Accept(tt.bundle); err == nil {
				t.Error("the runtime prefers this bundle, but the script did not keep it")
			}
			want := []Change{{Tenant: f.tenant}}
			if !tt.announced {
				want = nil
			}
			if got := f.next(r); !slices.Equal(got, want) {
				t.Errorf("changes = %v, want %v", got, want)
			}
		})
	}
}

func TestPublishBundleRace(t *testing.T) {
	f := setup(t)
	var wg sync.WaitGroup
	for v := range int64(20) {
		b := f.bundle(v+1, time.Hour, "a")
		wg.Go(func() {
			if err := f.q.PublishBundle(t.Context(), policyPub, f.tenant, b); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	got, err := f.q.LatestBundle(t.Context(), f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := policy.Open(policyPub, got); err != nil || b.Version != 20 {
		t.Errorf("latest = version %d, %v, want 20", b.Version, err)
	}
}

func TestPublishBundleRefuses(t *testing.T) {
	f := setup(t)
	good := f.bundle(1, time.Hour, "a")
	forged := good
	forged.Signature = make([]byte, ed25519.SignatureSize)
	if err := f.q.PublishBundle(t.Context(), policyPub, f.tenant, forged); !errors.Is(err, policy.ErrBadSignature) {
		t.Errorf("forged bundle = %v, want ErrBadSignature", err)
	}
	if err := f.q.PublishBundle(t.Context(), policyPub, contracts.NewTenantID(), good); !errors.Is(err, policy.ErrWrongTenant) {
		t.Errorf("another tenant's bundle = %v, want ErrWrongTenant", err)
	}
	if _, err := f.q.LatestBundle(t.Context(), f.tenant); !errors.Is(err, policy.ErrNoBundle) {
		t.Errorf("a refused bundle was stored: %v", err)
	}
}

func TestKillSwitchReachesEveryRuntime(t *testing.T) {
	f := setup(t)
	one, two := f.follow(KillSwitchStream), f.follow(KillSwitchStream)
	k := engine.KillSwitch{Target: engine.TargetToken(f.agent, f.token), On: true}
	for range 2 { // a repeat is announced again, in case the relay stopped halfway
		if _, err := f.q.SetKillSwitch(t.Context(), f.tenant, k, 7); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range []*Follower{one, two} {
		got := f.next(r)
		if len(got) != 2 || got[0].Tenant != f.tenant || *got[0].KillSwitch != k || got[0].Version != 7 {
			t.Errorf("changes = %+v", got)
		}
		if again := f.next(r); len(again) != 0 {
			t.Errorf("read twice: %+v", again)
		}
	}
	if late := f.next(f.follow(KillSwitchStream)); len(late) != 0 {
		t.Errorf("a new runtime reads old changes: %+v", late)
	}
	for name, target := range map[string]engine.Target{"empty": {}, "agent without ID": {Scope: "agent"}, "tenant with an ID": {Scope: "tenant", Agent: f.agent}} {
		if _, err := f.q.SetKillSwitch(t.Context(), f.tenant, engine.KillSwitch{Target: target, On: true}, 8); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestUntrustedEntries puts entries on the streams that ZTG would never write.
func TestUntrustedEntries(t *testing.T) {
	f := setup(t)
	add := func(stream string, values ...string) {
		t.Helper()
		if err := f.rdb.XAdd(t.Context(), &goredis.XAddArgs{Stream: stream, Values: values}).Err(); err != nil {
			t.Fatal(err)
		}
	}
	good := fmt.Sprintf(`{"target":{"scope":"agent","agent_id":%q},"on":true}`, f.agent)
	r := f.follow(KillSwitchStream)
	bad := [][]string{
		{"change", good, "version", "1"},
		{"tid", "", "change", good, "version", "1"},
		{"tid", "00000000-0000-0000-0000-000000000000", "change", good, "version", "1"},
		{"tid", strings.ToUpper(f.tenant.String()), "change", good, "version", "1"},
		{"tid", f.tenant.String(), "change", `{"target":{"scope":"agent"},"on":true}`, "version", "1"},
		{"tid", f.tenant.String(), "change", strings.Replace(good, `"on"`, `"extra":1,"on"`, 1), "version", "1"},
		{"tid", f.tenant.String(), "change", good, "version", "x"},
		{"tid", f.tenant.String()},
	}
	for _, values := range bad {
		add(KillSwitchStream, values...)
	}
	add(KillSwitchStream, "tid", f.tenant.String(), "change", good, "version", "1")
	got, err := r.Next(t.Context(), 10*time.Millisecond)
	if len(got) != 1 || err == nil || strings.Count(err.Error(), "refused entry") != len(bad) {
		t.Errorf("Next = %+v, %v; want only the good entry and %d refused", got, err, len(bad))
	}
	if again := f.next(r); len(again) != 0 {
		t.Errorf("refused entries came back: %+v", again)
	}

	p := f.follow(PolicyStream)
	add(PolicyStream, "x", "y")
	if got, err := p.Next(t.Context(), 10*time.Millisecond); err == nil || len(got) != 0 {
		t.Errorf("Next = %+v, %v, want the entry refused", got, err)
	}
}

func TestDeliver(t *testing.T) {
	f := setup(t)
	deliver := func(topic string, id int64, payload any) ([]Swept, error) {
		t.Helper()
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		e := engine.OutboxEvent{ID: id, TenantID: f.tenant, Topic: topic, Payload: data}
		first, err := f.q.Deliver(t.Context(), policyPub, e)
		if err == nil {
			// The outbox may deliver everything twice.
			if again, err := f.q.Deliver(t.Context(), policyPub, e); err != nil || len(again) != 0 {
				t.Errorf("second %s event = %v, %v", topic, again, err)
			}
		}
		return first, err
	}
	want := f.bundle(1, time.Hour, "a")
	if _, err := deliver(engine.TopicPolicy, 1, want); err != nil {
		t.Error(err)
	}
	if got, err := f.q.LatestBundle(t.Context(), f.tenant); err != nil || string(got.Payload) != string(want.Payload) {
		t.Errorf("LatestBundle = %s, %v", got.Payload, err)
	}

	q := cents("q", 100, time.Hour)
	for state, room := range map[contracts.ReservationState]bool{released: true, committed: false} {
		id := f.run(f.request("a", 100, q), inDoubt)
		if _, err := deliver(engine.TopicReservation, 2, engine.Reconciliation{ID: id, State: state}); err != nil {
			t.Error(err)
		}
		if _, err := f.q.Reserve(t.Context(), f.request("b", 1, q)); (err == nil) != room {
			t.Errorf("after state %d: Reserve = %v", state, err)
		}
		f.agent = contracts.NewAgentID()
	}
	if _, err := deliver(engine.TopicReservation, 3, engine.Reconciliation{ID: contracts.NewReservationID(), State: inDoubt}); err == nil {
		t.Error("a reconciliation without an outcome was accepted")
	}

	r := f.ask("c")
	f.held(r, contracts.ApprovalPending)
	if _, err := deliver(engine.TopicApproval, 4, engine.Decision{ID: r.Approval, Approved: true, Permit: []byte("{}")}); err != nil {
		t.Error(err)
	}
	f.wantState(r.Approval, contracts.ApprovalApproved)
	got, err := deliver(engine.TopicKillSwitch, 5, engine.KillSwitch{Target: engine.TargetAgent(f.agent), On: true})
	if err != nil || !slices.Equal(got, []Swept{{r.ID, released}}) {
		t.Errorf("kill-switch event = %v, %v", got, err)
	}
	if _, err := f.q.Reserve(t.Context(), f.request("d", 0)); !errors.Is(err, engine.ErrRevoked) {
		t.Errorf("Reserve = %v, want ErrRevoked", err)
	}
	for _, topic := range []string{"", "other", engine.TopicPolicy, engine.TopicKillSwitch, engine.TopicReservation, engine.TopicApproval} {
		if _, err := deliver(topic, 6, map[string]any{"unknown": 1}); err == nil {
			t.Errorf("topic %q with an unknown payload was accepted", topic)
		}
	}
}

func TestTaint(t *testing.T) {
	f := setup(t)
	check := func(tenant contracts.TenantID, agent contracts.AgentID, human string, want bool) {
		t.Helper()
		if got, err := f.q.Tainted(t.Context(), tenant, agent, human); err != nil || got != want {
			t.Errorf("Tainted(%q) = %t, %v, want %t", human, got, err, want)
		}
	}
	taint := func(human string) {
		t.Helper()
		if err := f.q.Taint(t.Context(), f.tenant, f.agent, human); err != nil {
			t.Fatal(err)
		}
	}
	check(f.tenant, f.agent, "", false)
	taint("")
	taint("ana")
	check(f.tenant, f.agent, "", true)
	check(f.tenant, f.agent, "ana", true)
	check(f.tenant, f.agent, "ben", false) // another person's conversation
	check(f.tenant, contracts.NewAgentID(), "", false)
	taint("agent")
	for _, field := range []string{"agent", "human:ana", "human:agent"} {
		ttl := f.rdb.HPTTL(t.Context(), taintKey(f.tenant, f.agent), field).Val()
		if len(ttl) != 1 || ttl[0] <= (29*time.Minute).Milliseconds() || ttl[0] > (30*time.Minute).Milliseconds() {
			t.Errorf("%s expires in %v ms, want 30 minutes", field, ttl)
		}
	}
	if err := f.q.ClearTaint(t.Context(), f.tenant, f.agent); err != nil {
		t.Fatal(err)
	}
	check(f.tenant, f.agent, "", false)
	check(f.tenant, f.agent, "ana", false)

	other := contracts.NewTenantID() // not ready
	if got, err := f.q.Tainted(t.Context(), other, f.agent, ""); !got || !errors.Is(err, engine.ErrCoordUninitialized) {
		t.Errorf("Tainted without the ready marker = %t, %v, want tainted", got, err)
	}
	f.q.rdb = goredis.NewClient(&goredis.Options{Addr: "127.0.0.1:1", MaxRetries: -1, DialerRetries: 1})
	if got, err := f.q.Tainted(t.Context(), f.tenant, f.agent, ""); !got || !errors.Is(err, engine.ErrCoordUnavailable) {
		t.Errorf("Tainted without Redis = %t, %v, want tainted", got, err)
	}
	if err := f.q.Taint(t.Context(), f.tenant, f.agent, ""); !errors.Is(err, engine.ErrCoordUnavailable) {
		t.Errorf("Taint without Redis = %v, want ErrCoordUnavailable", err)
	}
	_ = f.q.rdb.Close()
}
