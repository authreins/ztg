package audit

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/authreins/ztg/pkg/contracts"
)

// ErrChainBroken means a row was changed, removed, reordered or signed by another key.
var ErrChainBroken = errors.New("audit chain broken")

// Head is the last row of a tenant's chain. A new chain starts from a Head with only
// the tenant set.
type Head struct {
	Tenant contracts.TenantID
	Seq    int64
	Hash   [sha256.Size]byte
}

// Row is one link in a chain. Payload is the exact JSON that was hashed, so it must be
// stored byte for byte, never as jsonb.
type Row struct {
	Seq       int64
	PrevHash  [sha256.Size]byte
	Hash      [sha256.Size]byte
	Payload   []byte
	Signature []byte
}

// Append links an event to the chain. The caller must hold a lock on the head, because
// two rows built on the same one would fork the chain.
func Append(key ed25519.PrivateKey, head Head, e contracts.AuditEvent) (Row, error) {
	if head.Tenant.IsZero() || e.TenantID != head.Tenant {
		return Row{}, errors.New("audit event does not belong to this chain's tenant")
	}
	payload, err := json.Marshal(e)
	if err != nil {
		return Row{}, fmt.Errorf("encode audit event: %w", err)
	}
	r := Row{Seq: head.Seq + 1, PrevHash: head.Hash, Hash: rowHash(head.Hash, payload), Payload: payload}
	r.Signature = ed25519.Sign(key, signedMessage(head.Tenant, r))
	return r, nil
}

// Verify checks that a row follows head and returns the new head. Rows deleted from
// the end leave no trace here: compare the final head with a copy kept elsewhere.
func Verify(key ed25519.PublicKey, head Head, r Row) (Head, error) {
	reason := ""
	switch {
	case r.Seq != head.Seq+1:
		reason = fmt.Sprintf("expected row %d", head.Seq+1)
	case r.PrevHash != head.Hash:
		reason = "does not link to the row before it"
	case r.Hash != rowHash(r.PrevHash, r.Payload):
		reason = "contents do not match the hash"
	case len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, signedMessage(head.Tenant, r), r.Signature):
		reason = "signature is not valid"
	}
	if reason != "" {
		return head, fmt.Errorf("%w at row %d: %s", ErrChainBroken, r.Seq, reason)
	}
	return Head{Tenant: head.Tenant, Seq: r.Seq, Hash: r.Hash}, nil
}

func rowHash(prev [sha256.Size]byte, payload []byte) [sha256.Size]byte {
	return sha256.Sum256(slices.Concat(prev[:], payload))
}

// signedMessage is tenant_id || seq || row_hash: 16 + 8 (big-endian) + 32 bytes.
func signedMessage(tenant contracts.TenantID, r Row) []byte {
	id := tenant.Bytes()
	msg := binary.BigEndian.AppendUint64(id[:], uint64(r.Seq))
	return append(msg, r.Hash[:]...)
}
