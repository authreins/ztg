package auth

import (
	"crypto/ed25519"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/authreins/ztg/pkg/contracts"
)

// ErrInvalidPermit means an approval was not signed for exactly this call, or is too old.
var ErrInvalidPermit = errors.New("approval permit is not valid for this call")

// Permit is a person's approval of one call. It is signed, so that write access to Redis is
// not enough to approve something.
type Permit struct {
	Tenant      contracts.TenantID      `json:"tenant_id"`
	Approval    contracts.ApprovalID    `json:"approval_id"`
	Reservation contracts.ReservationID `json:"reservation_id"`
	Agent       contracts.AgentID       `json:"agent_id"`
	Connector   string                  `json:"connector"`
	Tool        string                  `json:"tool"`
	ArgsSHA256  string                  `json:"args_sha256"`
	ExpiresAt   time.Time               `json:"expires_at"`
}

type signedPermit struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

// permitMessage keeps a permit's signature from passing as one for anything else.
func permitMessage(payload []byte) []byte {
	return append([]byte("ztg-hitl-permit-v1\x00"), payload...)
}

func SignPermit(key SigningKey, p Permit) ([]byte, error) {
	payload, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("encode permit: %w", err)
	}
	return json.Marshal(signedPermit{payload, ed25519.Sign(key.private, permitMessage(payload))})
}

// VerifyPermit checks that a permit was signed for this call and has not expired. The
// ExpiresAt of call is ignored.
func VerifyPermit(key PublicKey, permit []byte, call Permit, now time.Time) error {
	var s signedPermit
	if err := json.Unmarshal(permit, &s, json.RejectUnknownMembers(true)); err != nil {
		return ErrInvalidPermit
	}
	if len(key.key) != ed25519.PublicKeySize || !ed25519.Verify(key.key, permitMessage(s.Payload), s.Signature) {
		return ErrInvalidPermit
	}
	var got Permit
	if err := json.Unmarshal(s.Payload, &got, json.RejectUnknownMembers(true)); err != nil {
		return ErrInvalidPermit
	}
	call.ExpiresAt = got.ExpiresAt
	if got != call || !now.Before(got.ExpiresAt) {
		return ErrInvalidPermit
	}
	return nil
}
