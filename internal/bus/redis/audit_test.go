package redis

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/pkg/contracts"
)

func (f *fixture) event() contracts.AuditEvent {
	amount := contracts.Cents(5)
	return contracts.AuditEvent{
		ID: contracts.NewAuditID(), TenantID: f.tenant, AgentID: f.agent, Trigger: contracts.TriggerCron, Tool: "refund",
		RedactedArgs: json.RawMessage(`{"b":1,"a":2}`), OccurredAt: f.clock.Add(123456789), PolicyVersion: 3,
		Reservation: &contracts.Reservation{
			ID: contracts.NewReservationID(), AuditID: contracts.NewAuditID(), State: contracts.StateReserved, Amount: &amount, Quotas: map[string]int64{"org:q": 60},
		},
		Approval: &contracts.Approval{ID: contracts.NewApprovalID(), State: contracts.ApprovalPending, ExpiresAt: f.clock},
	}
}

func (f *fixture) queue(events ...contracts.AuditEvent) {
	f.Helper()
	for _, e := range events {
		if err := f.q.AppendAudit(f.Context(), e); err != nil {
			f.Fatal(err)
		}
	}
}

func (f *fixture) consume(replica string, save func(contracts.AuditEvent) error) (int, error) {
	return f.q.ConsumeAudit(f.Context(), replica, 10*time.Millisecond, func(_ context.Context, e contracts.AuditEvent) error { return save(e) })
}

func (f *fixture) wantQueue(n int64) {
	f.Helper()
	if got := f.rdb.XLen(f.Context(), auditStream).Val(); got != n {
		f.Errorf("%d events in the queue, want %d", got, n)
	}
	if p, err := f.rdb.XPending(f.Context(), auditStream, auditGroup).Result(); err != nil || p.Count > n {
		f.Errorf("%+v events pending, %v, want at most %d", p, err, n)
	}
}

func TestAuditQueue(t *testing.T) {
	f := setup(t)
	if n, err := f.consume("one", nil); n != 0 || err != nil {
		t.Errorf("empty queue: %d, %v", n, err)
	}
	want := f.event()
	f.queue(want)
	var got contracts.AuditEvent
	if n, err := f.consume("one", func(e contracts.AuditEvent) error { got = e; return nil }); n != 1 || err != nil {
		t.Fatalf("ConsumeAudit = %d, %v", n, err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("event = %+v, want %+v", got, want)
	}
	f.wantQueue(0)
}

func TestAuditReplicasShareTheWork(t *testing.T) {
	f := setup(t)
	const n = 250
	for range n {
		f.queue(f.event())
	}
	var mu sync.Mutex
	seen := map[contracts.AuditID]int{}
	var wg sync.WaitGroup
	for _, replica := range []string{"one", "two", "three"} {
		wg.Go(func() {
			for {
				saved, err := f.consume(replica, func(e contracts.AuditEvent) error {
					mu.Lock()
					defer mu.Unlock()
					seen[e.ID]++
					return nil
				})
				if err != nil {
					t.Error(err)
				}
				if saved == 0 {
					return
				}
			}
		})
	}
	wg.Wait()
	for id, times := range seen {
		if times != 1 {
			t.Errorf("event %s was saved %d times", id, times)
		}
	}
	if len(seen) != n {
		t.Errorf("%d events saved, want %d", len(seen), n)
	}
	f.wantQueue(0)
}

func TestAuditEventsSurviveFailures(t *testing.T) {
	f := setup(t)
	bad, good := f.event(), f.event()
	f.queue(bad, good)
	boom := errors.New("database is down")
	save := func(e contracts.AuditEvent) error {
		if e.ID == bad.ID {
			return boom
		}
		return nil
	}
	// One event fails; the other must still get through.
	if n, err := f.consume("one", save); n != 1 || !errors.Is(err, boom) {
		t.Errorf("ConsumeAudit = %d, %v, want 1 and the error", n, err)
	}
	f.wantQueue(1)
	if n, err := f.consume("two", save); n != 0 || err != nil {
		t.Errorf("taken over too early: %d, %v", n, err)
	}
	f.q.auditRetry = 0
	if n, err := f.consume("two", func(contracts.AuditEvent) error { return nil }); n != 1 || err != nil {
		t.Errorf("another replica takes over %d events, %v, want 1", n, err)
	}
	f.wantQueue(0)
}

func TestAuditRefusesUntrustedEntries(t *testing.T) {
	f := setup(t)
	e := f.event()
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	entries := [][]string{
		{"event", string(data)},
		{"tid", "x", "event", string(data)},
		{"tid", contracts.NewTenantID().String(), "event", string(data)},
		{"tid", f.tenant.String(), "event", `{"unknown":1}`},
		{"tid", f.tenant.String()},
	}
	for _, values := range entries {
		if err := f.rdb.XAdd(t.Context(), &goredis.XAddArgs{Stream: auditStream, Values: values}).Err(); err != nil {
			t.Fatal(err)
		}
	}
	f.queue(e)
	n, err := f.consume("one", func(got contracts.AuditEvent) error {
		if got.ID != e.ID || got.TenantID != f.tenant {
			t.Errorf("saved %+v", got)
		}
		return nil
	})
	if n != 1 || err == nil {
		t.Errorf("ConsumeAudit = %d, %v, want 1 saved and an error", n, err)
	}
	f.wantQueue(int64(len(entries))) // evidence is kept, not dropped

	e.TenantID = contracts.TenantID{}
	if err := f.q.AppendAudit(t.Context(), e); err == nil {
		t.Error("an event without a tenant was queued")
	}
}

func TestAuditQueueDown(t *testing.T) {
	f := setup(t)
	f.q.rdb = goredis.NewClient(&goredis.Options{Addr: "127.0.0.1:1", MaxRetries: -1, DialerRetries: 1})
	defer func() { _ = f.q.rdb.Close() }()
	if err := f.q.AppendAudit(t.Context(), f.event()); !errors.Is(err, engine.ErrCoordUnavailable) {
		t.Errorf("AppendAudit = %v, want ErrCoordUnavailable", err)
	}
}
