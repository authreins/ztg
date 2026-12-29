package postgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/authreins/ztg/internal/audit"
	"github.com/authreins/ztg/internal/auth"
	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/internal/store/postgres/sqlcgen"
	"github.com/authreins/ztg/internal/tenant"
	"github.com/authreins/ztg/packs"
	"github.com/authreins/ztg/pkg/contracts"
)

var testKey = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))

func TestCreateAndLookupTenant(t *testing.T) {
	s := openStore(t)
	// Several replicas start at once and all want the same tenant.
	const n = 8
	ids := make([]contracts.TenantID, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { ids[i], errs[i] = s.CreateTenant(t.Context(), "default", "Default") })
	}
	wg.Wait()
	var created []contracts.TenantID
	for i := range n {
		if errs[i] == nil {
			created = append(created, ids[i])
		} else if !errors.Is(errs[i], ErrSlugTaken) {
			t.Errorf("CreateTenant: %v", errs[i])
		}
	}
	if len(created) != 1 {
		t.Fatalf("%d replicas created the tenant, want 1", len(created))
	}
	got, err := s.LookupTenant(t.Context(), "default")
	if want := (Tenant{ID: created[0], Slug: "default", Status: "active"}); err != nil || got != want {
		t.Errorf("LookupTenant = %+v, %v, want %+v", got, err, want)
	}
	if _, err := s.LookupTenant(t.Context(), "nobody"); !errors.Is(err, ErrTenantNotFound) {
		t.Errorf("LookupTenant(nobody) = %v, want ErrTenantNotFound", err)
	}
	if _, err := s.CreateTenant(t.Context(), "Not A Slug", "x"); err == nil || errors.Is(err, ErrSlugTaken) {
		t.Errorf("CreateTenant with a bad slug = %v", err)
	}
}

func TestInTenantNeedsATenant(t *testing.T) {
	s := openStore(t)
	err := s.InTenant(t.Context(), func(contracts.TenantID, *sqlcgen.Queries) error {
		t.Error("ran without a tenant")
		return nil
	})
	if !errors.Is(err, tenant.ErrNoTenant) {
		t.Errorf("error = %v, want ErrNoTenant", err)
	}
}

// TestTenantDoesNotOutliveTheTransaction reuses one connection, as the pool does.
func TestTenantDoesNotOutliveTheTransaction(t *testing.T) {
	s, err := Open(t.Context(), urlFor(t, "ztg_app")+"?pool_max_conns=1")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, ctx := newTenant(t, s)
	boom := errors.New("boom")
	for _, want := range []error{nil, boom} {
		if err := s.InTenant(ctx, func(contracts.TenantID, *sqlcgen.Queries) error { return want }); !errors.Is(err, want) {
			t.Fatal(err)
		}
		var setting string
		var visible int
		if err := s.pool.QueryRow(t.Context(), "SELECT current_setting('app.current_tenant_id', true), (SELECT count(*) FROM tenants)").Scan(&setting, &visible); err != nil {
			t.Fatal(err)
		}
		if setting != "" || visible != 0 {
			t.Errorf("after the transaction the connection still has tenant %q and sees %d tenants", setting, visible)
		}
	}
}

func TestCopyTemplate(t *testing.T) {
	s := openStore(t)
	lib, err := packs.Load()
	if err != nil {
		t.Fatal(err)
	}
	_, ctxA := newTenant(t, s)
	b, ctxB := newTenant(t, s)
	for name, source := range lib.Sources {
		if _, err := s.CopyTemplate(ctxA, name, source); err != nil {
			t.Fatal(err)
		}
	}
	const name = "stripe-safe"
	if _, err := s.CopyTemplate(ctxA, name, lib.Sources[name]); !errors.Is(err, ErrPackExists) {
		t.Errorf("second copy = %v, want ErrPackExists", err)
	}
	id, err := s.CopyTemplate(ctxB, name, lib.Sources[name])
	if err != nil {
		t.Fatalf("another tenant's copy: %v", err)
	}
	var source, template string
	var unedited bool
	if err := connectAs(t, testURL).QueryRow(t.Context(), `SELECT source_yaml, template, template_sha256 = encode(sha256(convert_to(source_yaml, 'UTF8')), 'hex')
		FROM policy_packs WHERE tenant_id = $1 AND id = $2 AND name = template`, b, id).Scan(&source, &template, &unedited); err != nil {
		t.Fatal(err)
	}
	if source != string(lib.Sources[name]) || template != name || !unedited {
		t.Errorf("copy of %q is changed or its hash does not match", template)
	}
	if _, err := policy.ParsePack([]byte(source)); err != nil {
		t.Errorf("the stored copy no longer parses: %v", err)
	}
}

// signedPolicy builds a real bundle for one version.
func signedPolicy(id contracts.TenantID, version int64) (contracts.SignedBundle, error) {
	b, err := policy.Build(policy.Source{TenantID: id, TenantSlug: "acme", Version: version, IssuedAt: now, Lease: time.Hour})
	if err != nil {
		return contracts.SignedBundle{}, err
	}
	return policy.Sign(testKey, b)
}

func publish(ctx context.Context, s *Store, id contracts.TenantID) (int64, error) {
	return s.PublishPolicy(ctx, Publication{}, func(_ *sqlcgen.Queries, version int64) (contracts.SignedBundle, string, error) {
		b, err := signedPolicy(id, version)
		return b, "kid-1", err
	})
}

func TestPublishPolicyRace(t *testing.T) {
	s := openStore(t)
	id, ctx := newTenant(t, s)
	other, otherCtx := newTenant(t, s)
	const n = 20
	versions := make([]int64, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			var err error
			if versions[i], err = publish(ctx, s, id); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	slices.Sort(versions)
	for i, v := range versions {
		if v != int64(i+1) {
			t.Fatalf("versions = %v, want 1 to %d", versions, n)
		}
	}
	if v, err := publish(otherCtx, s, other); err != nil || v != 1 {
		t.Errorf("another tenant's first version = %d, %v, want 1", v, err)
	}

	admin := connectAs(t, testURL)
	var stored, queued, active int64
	if err := admin.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM policy_versions WHERE tenant_id = $1),
		(SELECT count(*) FROM outbox_events WHERE tenant_id = $1), (SELECT active_version FROM tenant_policy_state WHERE tenant_id = $1)`, id).Scan(&stored, &queued, &active); err != nil {
		t.Fatal(err)
	}
	if stored != n || queued != n || active != n {
		t.Errorf("stored %d, queued %d, active %d, want %d of each", stored, queued, active, n)
	}
	// The stored bytes must still verify.
	var saved contracts.SignedBundle
	if err := admin.QueryRow(t.Context(), "SELECT payload, signature FROM policy_versions WHERE tenant_id = $1 AND version = 7", id).Scan(&saved.Payload, &saved.Signature); err != nil {
		t.Fatal(err)
	}
	if b, err := policy.Open(testKey.Public().(ed25519.PublicKey), saved); err != nil || b.Version != 7 {
		t.Errorf("stored bundle = version %d, %v", b.Version, err)
	}
}

func TestPublishPolicyIsAllOrNothing(t *testing.T) {
	s := openStore(t)
	id, ctx := newTenant(t, s)
	other, _ := newTenant(t, s)
	boom := errors.New("boom")
	for name, build := range map[string]func(version int64) (contracts.SignedBundle, string, error){
		"build fails": func(int64) (contracts.SignedBundle, string, error) { return contracts.SignedBundle{}, "", boom },
		"other tenant": func(v int64) (contracts.SignedBundle, string, error) {
			b, err := signedPolicy(other, v)
			return b, "k", err
		},
		"other version": func(v int64) (contracts.SignedBundle, string, error) {
			b, err := signedPolicy(id, v+1)
			return b, "k", err
		},
		"short signature": func(v int64) (contracts.SignedBundle, string, error) {
			b, err := signedPolicy(id, v)
			b.Signature = b.Signature[:8]
			return b, "k", err
		},
	} {
		if v, err := s.PublishPolicy(ctx, Publication{}, func(_ *sqlcgen.Queries, v int64) (contracts.SignedBundle, string, error) { return build(v) }); err == nil || v != 0 {
			t.Errorf("%s: published version %d, %v", name, v, err)
		}
	}
	admin := connectAs(t, testURL)
	var rows int
	if err := admin.QueryRow(t.Context(), "SELECT (SELECT count(*) FROM policy_versions WHERE tenant_id = $1) + (SELECT count(*) FROM outbox_events WHERE tenant_id = $1)", id).Scan(&rows); err != nil || rows != 0 {
		t.Errorf("failed publishes left %d rows, %v", rows, err)
	}
	if v, err := publish(ctx, s, id); err != nil || v != 1 {
		t.Errorf("next publish = %d, %v, want version 1", v, err)
	}
}

func TestAuditChain(t *testing.T) {
	s := openStore(t)
	id, ctx := newTenant(t, s)
	const n = 20
	event := func() contracts.AuditEvent {
		return contracts.AuditEvent{
			ID: contracts.NewAuditID(), TenantID: id, AgentID: contracts.NewAgentID(), Trigger: contracts.TriggerCron,
			// Postgres keeps microseconds; a redelivered event must still count as the same.
			Tool: "refund", RedactedArgs: []byte(`{"b":1,"a":2}`), OccurredAt: now.Add(123456789 * time.Nanosecond),
		}
	}
	var wg sync.WaitGroup
	for range n {
		e := event()
		for range 2 { // the stream delivers every event twice
			wg.Go(func() {
				if err := s.AppendAudit(ctx, testKey, "kid-1", e); err != nil {
					t.Error(err)
				}
			})
		}
	}
	wg.Wait()

	var rows []audit.Row
	for after := int64(0); ; {
		page, err := s.AuditRows(ctx, after, 7)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		rows = append(rows, page...)
		after = page[len(page)-1].Seq
	}
	if len(rows) != n {
		t.Fatalf("%d rows, want %d", len(rows), n)
	}
	head := audit.Head{Tenant: id}
	for _, r := range rows {
		var err error
		if head, err = audit.Verify(testKey.Public().(ed25519.PublicKey), head, r); err != nil {
			t.Fatal(err)
		}
	}
	admin := connectAs(t, testURL)
	var seq int64
	var hash []byte
	if err := admin.QueryRow(t.Context(), "SELECT seq, row_hash FROM audit_heads WHERE tenant_id = $1", id).Scan(&seq, &hash); err != nil {
		t.Fatal(err)
	}
	if seq != head.Seq || [32]byte(hash) != head.Hash {
		t.Errorf("stored head is row %d, want the last row %d", seq, head.Seq)
	}

	_, otherCtx := newTenant(t, s)
	if err := s.AppendAudit(otherCtx, testKey, "kid-1", event()); err == nil {
		t.Error("an event was added to another tenant's chain")
	}
	if rows, err := s.AuditRows(otherCtx, 0, 10); err != nil || len(rows) != 0 {
		t.Errorf("another tenant reads %d audit rows, %v", len(rows), err)
	}
}

func TestRelay(t *testing.T) {
	s := openStore(t)
	r1, r2 := openRelay(t), openRelay(t)
	a, ctxA := newTenant(t, s)
	b, ctxB := newTenant(t, s)
	drain := func(send func(context.Context, engine.OutboxEvent) error) {
		t.Helper()
		if _, err := r1.Publish(t.Context(), 1000, send); err != nil {
			t.Fatal(err)
		}
	}
	drain(func(context.Context, engine.OutboxEvent) error { return nil }) // left over from other tests
	for range 2 {
		if _, err := publish(ctxA, s, a); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := publish(ctxB, s, b); err != nil {
		t.Fatal(err)
	}

	// Tenant A's events fail; tenant B's must still get through.
	boom := errors.New("bus down")
	n, err := r1.Publish(t.Context(), 10, func(_ context.Context, e engine.OutboxEvent) error {
		if e.TenantID == a {
			return boom
		}
		return nil
	})
	if n != 1 || !errors.Is(err, boom) {
		t.Errorf("Publish = %d, %v, want 1 sent and the bus error", n, err)
	}

	// While one relay holds the first event, another takes only the second.
	var first, second []engine.OutboxEvent
	n, err = r1.Publish(t.Context(), 1, func(ctx context.Context, e engine.OutboxEvent) error {
		first = append(first, e)
		_, err := r2.Publish(ctx, 10, func(_ context.Context, e engine.OutboxEvent) error {
			second = append(second, e)
			return nil
		})
		return err
	})
	if err != nil || n != 1 {
		t.Fatalf("Publish = %d, %v, want 1", n, err)
	}
	if len(first) != 1 || len(second) != 1 || first[0].ID >= second[0].ID {
		t.Fatalf("relays sent %+v and %+v, want one each, oldest first", first, second)
	}
	if e := first[0]; e.TenantID != a || e.Topic != engine.TopicPolicy || len(e.Payload) == 0 {
		t.Errorf("event = %+v", e)
	}
	drain(func(_ context.Context, e engine.OutboxEvent) error {
		t.Errorf("event %d was sent again", e.ID)
		return nil
	})

	// A relay that dies after sending has not marked the event, so it is sent again.
	if _, err := publish(ctxA, s, a); err != nil {
		t.Fatal(err)
	}
	dying, cancel := context.WithCancel(t.Context())
	if n, err := r1.Publish(dying, 10, func(context.Context, engine.OutboxEvent) error { cancel(); return nil }); err == nil || n != 0 {
		t.Errorf("Publish of a dying relay = %d, %v, want an error", n, err)
	}
	if n, err := r2.Publish(t.Context(), 10, func(context.Context, engine.OutboxEvent) error { return nil }); err != nil || n != 1 {
		t.Errorf("Publish after the crash = %d, %v, want the event again", n, err)
	}
}

// TestRelayGetsPastBadEvents makes sure that events which keep failing never hold back a
// kill-switch that comes after them.
func TestRelayGetsPastBadEvents(t *testing.T) {
	s, r := openStore(t), openRelay(t)
	id, ctx := newTenant(t, s)
	for range 5 {
		if _, err := publish(ctx, s, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetKillSwitch(ctx, engine.KillSwitch{Target: engine.TargetTenant(), On: true}, contracts.UserID{}, ""); err != nil {
		t.Fatal(err)
	}
	tries, broken := 0, errors.New("broken event")
	send := func(_ context.Context, e engine.OutboxEvent) error {
		if e.TenantID != id {
			return nil // left over from other tests
		}
		tries++
		if e.Topic == engine.TopicPolicy {
			return broken
		}
		return nil
	}
	if n, err := r.Publish(t.Context(), 2, send); n < 1 || !errors.Is(err, broken) || tries != 6 {
		t.Errorf("Publish = %d, %v after %d tries, want the kill-switch sent after 6", n, err, tries)
	}

	// Nothing gets through while Redis is away, so the rest is not even tried.
	tries, broken = 0, fmt.Errorf("%w: no route", engine.ErrCoordUnavailable)
	if n, err := r.Publish(t.Context(), 2, send); n != 0 || !errors.Is(err, broken) || tries != 1 {
		t.Errorf("Publish without Redis = %d, %v after %d tries, want 1", n, err, tries)
	}
	broken = nil
	if n, err := r.Publish(t.Context(), 2, send); n != 5 || err != nil {
		t.Errorf("Publish = %d, %v, want the 5 policies", n, err)
	}
}

func TestReservations(t *testing.T) {
	s := openStore(t)
	admin := connectAs(t, testURL)
	const (
		reserved, committed = contracts.StateReserved, contracts.StateCommitted
		released, inDoubt   = contracts.StateReleased, contracts.StateInDoubt
	)
	// Each case applies its states in order, one event each.
	for name, tt := range map[string]struct {
		states []contracts.ReservationState
		want   string
	}{
		"held":                       {[]contracts.ReservationState{reserved}, "RESERVED"},
		"committed":                  {[]contracts.ReservationState{reserved, committed}, "COMMITTED"},
		"released":                   {[]contracts.ReservationState{reserved, released}, "RELEASED"},
		"in doubt":                   {[]contracts.ReservationState{reserved, inDoubt}, "IN_DOUBT"},
		"retry succeeded":            {[]contracts.ReservationState{reserved, inDoubt, committed}, "COMMITTED"},
		"a retry never releases":     {[]contracts.ReservationState{reserved, inDoubt, released}, "IN_DOUBT"},
		"commit arrives first":       {[]contracts.ReservationState{committed, reserved, inDoubt, released}, "COMMITTED"},
		"release arrives first":      {[]contracts.ReservationState{released, reserved, inDoubt}, "RELEASED"},
		"proof beats a wrong answer": {[]contracts.ReservationState{released, committed}, "COMMITTED"},
	} {
		t.Run(name, func(t *testing.T) {
			id, ctx := newTenant(t, s)
			amount := contracts.Cents(1<<52 - 1)
			r := contracts.Reservation{
				ID: contracts.NewReservationID(), AuditID: contracts.NewAuditID(), Write: true, Amount: &amount, Currency: "USD",
			}
			agent := contracts.NewAgentID()
			for i, state := range tt.states {
				r.State, r.SentAt = state, nil
				if state != reserved {
					r.SentAt = new(now.Add(-time.Duration(i) * time.Minute)) // the first is the latest
				}
				r.Quotas = map[string]int64{"org:all": 86400, "agent:" + string(rune('a'+i)): 60}
				e := contracts.AuditEvent{
					ID: contracts.NewAuditID(), TenantID: id, AgentID: agent, Trigger: contracts.TriggerCron, Connector: "stripe-api", Tool: "refund",
					ArgsSHA256: "00000000000000000000000000000000000000000000000000000000000000ab", OccurredAt: now, Reservation: &r,
				}
				for range 2 {
					if err := s.AppendAudit(ctx, testKey, "kid-1", e); err != nil {
						t.Fatal(err)
					}
				}
			}
			var state string
			var same bool
			var sent *time.Time
			var quotas map[string]int64
			if err := admin.QueryRow(t.Context(), `SELECT state, sent_at, quotas,
					audit_id = $3 AND agent_id = $4 AND connector = 'stripe-api' AND tool_name = 'refund' AND right(args_sha256, 2) = 'ab'
					AND is_write AND amount_cents = $5 AND currency = 'USD'
				FROM quota_reservations WHERE tenant_id = $1 AND id = $2`, id, r.ID, r.AuditID, agent, amount).Scan(&state, &sent, &quotas, &same); err != nil {
				t.Fatal(err)
			}
			if state != tt.want || !same || len(quotas) != len(tt.states)+1 || quotas["org:all"] != 86400 {
				t.Errorf("state %s, same call %t, quotas %v; want %s", state, same, quotas, tt.want)
			}
			first := slices.IndexFunc(tt.states, func(s contracts.ReservationState) bool { return s != reserved })
			if first < 0 {
				if sent != nil {
					t.Errorf("sent at %s, want never", sent)
				}
			} else if want := now.Add(-time.Duration(first) * time.Minute); sent == nil || !sent.Equal(want) {
				t.Errorf("sent at %v, want the latest time %s", sent, want)
			}
		})
	}
}

// A reservation that Postgres refuses must not leave its audit row behind, or the event
// would count as a duplicate when it comes again.
func TestAuditAndReservationTogether(t *testing.T) {
	s := openStore(t)
	id, ctx := newTenant(t, s)
	e := contracts.AuditEvent{
		ID: contracts.NewAuditID(), TenantID: id, AgentID: contracts.NewAgentID(), Trigger: contracts.TriggerCron, Tool: "refund", OccurredAt: now,
		ArgsSHA256:  "0000000000000000000000000000000000000000000000000000000000000000",
		Reservation: &contracts.Reservation{ID: contracts.NewReservationID(), AuditID: contracts.NewAuditID(), State: contracts.StateInDoubt},
	}
	if err := s.AppendAudit(ctx, testKey, "kid-1", e); err == nil {
		t.Error("a call in doubt without a send time was accepted")
	}
	if rows, err := s.AuditRows(ctx, 0, 10); err != nil || len(rows) != 0 {
		t.Errorf("%d audit rows, %v, want none", len(rows), err)
	}
	e.Reservation.SentAt = &now
	if err := s.AppendAudit(ctx, testKey, "kid-1", e); err != nil {
		t.Error(err)
	}
	if rows, err := s.AuditRows(ctx, 0, 10); err != nil || len(rows) != 1 {
		t.Errorf("%d audit rows, %v, want 1", len(rows), err)
	}
}

func TestReconcileReservation(t *testing.T) {
	s := openStore(t)
	admin := connectAs(t, testURL)
	id, ctx := newTenant(t, s)
	_, otherCtx := newTenant(t, s)
	user := contracts.NewUserID()
	keys, err := auth.DeriveKeys(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	add := func(state contracts.ReservationState) contracts.ReservationID {
		t.Helper()
		r := contracts.Reservation{ID: contracts.NewReservationID(), AuditID: contracts.NewAuditID(), State: state, SentAt: &now}
		if err := s.AppendAudit(ctx, testKey, "kid-1", contracts.AuditEvent{
			ID: r.AuditID, TenantID: id, AgentID: contracts.NewAgentID(), Trigger: contracts.TriggerCron, Tool: "refund", OccurredAt: now,
			ArgsSHA256: "0000000000000000000000000000000000000000000000000000000000000000", Reservation: &r,
		}); err != nil {
			t.Fatal(err)
		}
		return r.ID
	}
	check := func(r contracts.ReservationID, state string, events ...string) {
		t.Helper()
		var got string
		if err := admin.QueryRow(t.Context(), "SELECT state FROM quota_reservations WHERE tenant_id = $1 AND id = $2", id, r).Scan(&got); err != nil || got != state {
			t.Errorf("state = %s, %v, want %s", got, err, state)
		}
		queued := queryStrings(t, admin, `SELECT convert_from(payload, 'UTF8') FROM outbox_events
			WHERE tenant_id = $1 AND topic = 'reservation' AND strpos(convert_from(payload, 'UTF8'), $2) > 0`, id, r.String())
		if !slices.Equal(queued, events) {
			t.Errorf("queued %v, want %v", queued, events)
		}
	}

	for happened, want := range map[bool]string{true: "COMMITTED", false: "RELEASED"} {
		r := add(contracts.StateInDoubt)
		if _, err := s.ReconcileReservation(otherCtx, keys, r, user, happened); !errors.Is(err, ErrNotInDoubt) {
			t.Errorf("another tenant's attempt = %v, want ErrNotInDoubt", err)
		}
		check(r, "IN_DOUBT")
		// Several people answer at once.
		errs := make([]error, 8)
		var wg sync.WaitGroup
		for i := range errs {
			wg.Go(func() { _, errs[i] = s.ReconcileReservation(ctx, keys, r, user, happened) })
		}
		wg.Wait()
		won := 0
		for _, err := range errs {
			if err == nil {
				won++
			} else if !errors.Is(err, ErrNotInDoubt) {
				t.Error(err)
			}
		}
		if won != 1 {
			t.Errorf("%d attempts succeeded, want 1", won)
		}
		if _, err := s.ReconcileReservation(ctx, keys, r, user, !happened); !errors.Is(err, ErrNotInDoubt) {
			t.Errorf("a later change of mind = %v, want ErrNotInDoubt", err)
		}
		check(r, want, `{"id":"`+r.String()+`","state":"`+want+`"}`)
	}
	for _, state := range []contracts.ReservationState{contracts.StateReserved, contracts.StateCommitted, contracts.StateReleased} {
		r := add(state)
		if _, err := s.ReconcileReservation(ctx, keys, r, user, false); !errors.Is(err, ErrNotInDoubt) {
			t.Errorf("reconcile from state %d = %v, want ErrNotInDoubt", state, err)
		}
	}
	if _, err := s.ReconcileReservation(ctx, keys, contracts.NewReservationID(), user, true); !errors.Is(err, ErrNotInDoubt) {
		t.Errorf("reconcile of nothing = %v, want ErrNotInDoubt", err)
	}
}
