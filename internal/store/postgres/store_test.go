package postgres

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/authreins/ztg/internal/audit"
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
	b, err := policy.Build(policy.Source{TenantID: id, Version: version, IssuedAt: now, Lease: time.Hour})
	if err != nil {
		return contracts.SignedBundle{}, err
	}
	return policy.Sign(testKey, b)
}

func publish(ctx context.Context, s *Store, id contracts.TenantID) (int64, error) {
	return s.PublishPolicy(ctx, func(_ *sqlcgen.Queries, version int64) (contracts.SignedBundle, string, error) {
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
		if v, err := s.PublishPolicy(ctx, func(_ *sqlcgen.Queries, v int64) (contracts.SignedBundle, string, error) { return build(v) }); err == nil || v != 0 {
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
	drain := func(send func(context.Context, Event) error) {
		t.Helper()
		if _, err := r1.Publish(t.Context(), 1000, send); err != nil {
			t.Fatal(err)
		}
	}
	drain(func(context.Context, Event) error { return nil }) // left over from other tests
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
	n, err := r1.Publish(t.Context(), 10, func(_ context.Context, e Event) error {
		if e.TenantID == a {
			return boom
		}
		return nil
	})
	if n != 1 || !errors.Is(err, boom) {
		t.Errorf("Publish = %d, %v, want 1 sent and the bus error", n, err)
	}

	// While one relay holds the first event, another takes only the second.
	var first, second []Event
	n, err = r1.Publish(t.Context(), 1, func(ctx context.Context, e Event) error {
		first = append(first, e)
		_, err := r2.Publish(ctx, 10, func(_ context.Context, e Event) error {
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
	if e := first[0]; e.TenantID != a || e.Topic != TopicPolicy || len(e.Payload) == 0 {
		t.Errorf("event = %+v", e)
	}
	drain(func(_ context.Context, e Event) error {
		t.Errorf("event %d was sent again", e.ID)
		return nil
	})

	// A relay that dies after sending has not marked the event, so it is sent again.
	if _, err := publish(ctxA, s, a); err != nil {
		t.Fatal(err)
	}
	dying, cancel := context.WithCancel(t.Context())
	if n, err := r1.Publish(dying, 10, func(context.Context, Event) error { cancel(); return nil }); err == nil || n != 0 {
		t.Errorf("Publish of a dying relay = %d, %v, want an error", n, err)
	}
	if n, err := r2.Publish(t.Context(), 10, func(context.Context, Event) error { return nil }); err != nil || n != 1 {
		t.Errorf("Publish after the crash = %d, %v, want the event again", n, err)
	}
}
