package audit

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/authreins/ztg/pkg/contracts"
)

var (
	testTenant       = contracts.NewTenantID()
	testPub, testKey = mustKey()
	testTime         = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	genesis          = Head{Tenant: testTenant}
)

func mustKey() (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	return pub, priv
}

func event(n int) contracts.AuditEvent {
	return contracts.AuditEvent{
		ID: contracts.NewAuditID(), TenantID: testTenant, AgentID: contracts.NewAgentID(), Trigger: contracts.TriggerCron,
		Tool: fmt.Sprintf("tool-%d", n), RedactedArgs: json.RawMessage(`{"b":1,"a":2}`), OccurredAt: testTime,
	}
}

func chain(t *testing.T, key ed25519.PrivateKey, n int) []Row {
	t.Helper()
	head, rows := genesis, []Row(nil)
	for i := range n {
		row, err := Append(key, head, event(i))
		if err != nil {
			t.Fatal(err)
		}
		rows, head = append(rows, row), Head{Tenant: testTenant, Seq: row.Seq, Hash: row.Hash}
	}
	return rows
}

func verifyAll(from Head, rows []Row) (Head, error) {
	head := from
	for _, r := range rows {
		var err error
		if head, err = Verify(testPub, head, r); err != nil {
			return head, err
		}
	}
	return head, nil
}

// The format is fixed: changing it would make every existing chain unverifiable.
func TestRowFormat(t *testing.T) {
	rows := chain(t, testKey, 2)
	row := rows[1]
	if row.Seq != 2 || row.PrevHash != rows[0].Hash || rows[0].PrevHash != ([32]byte{}) {
		t.Fatalf("rows are not linked: %+v", rows)
	}
	if want := sha256.Sum256(slices.Concat(row.PrevHash[:], row.Payload)); row.Hash != want {
		t.Error("hash is not sha256(prev_hash || payload)")
	}
	tenant := testTenant.Bytes()
	msg := slices.Concat(tenant[:], binary.BigEndian.AppendUint64(nil, 2), row.Hash[:])
	if len(msg) != 56 || !ed25519.Verify(testPub, msg, row.Signature) {
		t.Error("signature does not cover tenant_id || seq || row_hash")
	}
	var e contracts.AuditEvent
	if err := json.Unmarshal(row.Payload, &e); err != nil || e.Tool != "tool-1" {
		t.Errorf("payload = %s, %v", row.Payload, err)
	}
}

func TestVerifyIntactChain(t *testing.T) {
	rows := chain(t, testKey, 5)
	head, err := verifyAll(genesis, rows)
	if err != nil || head.Seq != 5 || head.Hash != rows[4].Hash {
		t.Fatalf("head = %+v, %v", head, err)
	}
	// Old partitions can be dropped: verification may start from a known row.
	if _, err := verifyAll(Head{Tenant: testTenant, Seq: 3, Hash: rows[2].Hash}, rows[3:]); err != nil {
		t.Errorf("from row 3: %v", err)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	_, attackerKey := mustKey()
	tests := []struct {
		name   string
		tamper func(rows []Row) []Row
	}{
		{"edited payload", func(r []Row) []Row {
			r[2].Payload = bytes.Replace(r[2].Payload, []byte("tool-2"), []byte("tool-9"), 1)
			return r
		}},
		{"edited payload with a fresh hash", func(r []Row) []Row {
			r[2].Payload = bytes.Replace(r[2].Payload, []byte("tool-2"), []byte("tool-9"), 1)
			r[2].Hash = sha256.Sum256(slices.Concat(r[2].PrevHash[:], r[2].Payload))
			return r
		}},
		{"deleted row", func(r []Row) []Row { return slices.Delete(r, 2, 3) }},
		{"deleted first row", func(r []Row) []Row { return r[1:] }},
		{"deleted and renumbered", func(r []Row) []Row {
			r = slices.Delete(r, 2, 3)
			r[2].Seq = 3
			return r
		}},
		{"swapped rows", func(r []Row) []Row { r[1], r[2] = r[2], r[1]; return r }},
		{"repeated row", func(r []Row) []Row { return slices.Insert(r, 2, r[1]) }},
		{"changed link", func(r []Row) []Row { r[2].PrevHash[0] ^= 1; return r }},
		{"missing signature", func(r []Row) []Row { r[2].Signature = nil; return r }},
		{"signature from another row", func(r []Row) []Row { r[2].Signature = r[1].Signature; return r }},
		{"whole chain rewritten without the key", func([]Row) []Row { return chain(t, attackerKey, 5) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := verifyAll(genesis, tt.tamper(chain(t, testKey, 5))); !errors.Is(err, ErrChainBroken) {
				t.Errorf("error = %v, want ErrChainBroken", err)
			}
		})
	}
}

// Rows that carry valid signatures but do not belong in this place.
func TestVerifyRejectsSignedStrays(t *testing.T) {
	rows := chain(t, testKey, 4)
	second := Head{Tenant: testTenant, Seq: 2, Hash: rows[1].Hash}

	fork, err := Append(testKey, second, event(99))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyAll(genesis, []Row{rows[0], rows[1], fork, rows[3]}); !errors.Is(err, ErrChainBroken) {
		t.Errorf("a forked row was accepted: %v", err)
	}

	second.Seq = 7
	skipped, err := Append(testKey, second, event(99))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyAll(genesis, []Row{rows[0], rows[1], skipped}); !errors.Is(err, ErrChainBroken) {
		t.Errorf("a gap in the row numbers was accepted: %v", err)
	}
}

func TestChainsAreBoundToTheirTenant(t *testing.T) {
	other := Head{Tenant: contracts.NewTenantID()}
	if _, err := Append(testKey, other, event(0)); err == nil {
		t.Error("an event was added to another tenant's chain")
	}
	if _, err := Append(testKey, Head{}, contracts.AuditEvent{}); err == nil {
		t.Error("an event without a tenant was accepted")
	}
	if _, err := verifyAll(other, chain(t, testKey, 1)); !errors.Is(err, ErrChainBroken) {
		t.Errorf("another tenant's rows verified: %v", err)
	}
}

// A known limit: the rows alone cannot show that later ones were deleted. The returned
// head is what a caller compares with an external copy.
func TestTruncationShowsOnlyInTheHead(t *testing.T) {
	head, err := verifyAll(genesis, chain(t, testKey, 5)[:3])
	if err != nil || head.Seq != 3 {
		t.Errorf("head = %+v, %v", head, err)
	}
}
