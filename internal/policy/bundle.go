package policy

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/authreins/ztg/pkg/contracts"
)

var (
	ErrBadSignature = errors.New("policy bundle signature is not valid")
	ErrNoBundle     = errors.New("no policy bundle loaded")
	ErrLeaseExpired = errors.New("policy bundle lease expired")
	ErrStaleBundle  = errors.New("policy bundle neither newer nor a longer lease")
	ErrWrongTenant  = errors.New("policy bundle belongs to another tenant")
	// ErrOldBundle means that the bundle lacks something which this version needs.
	ErrOldBundle = errors.New("the policy was published by an older version of ZTG, publish it again")
)

// signedMessage prefixes the payload, so a signature made for another purpose with the
// same key never passes as a bundle.
func signedMessage(payload []byte) []byte {
	return append([]byte("ztg-policy-bundle-v1\x00"), payload...)
}

func Sign(key ed25519.PrivateKey, b contracts.PolicyBundle) (contracts.SignedBundle, error) {
	payload, err := json.Marshal(b)
	if err != nil {
		return contracts.SignedBundle{}, fmt.Errorf("encode policy bundle: %w", err)
	}
	return contracts.SignedBundle{Payload: payload, Signature: ed25519.Sign(key, signedMessage(payload))}, nil
}

// Open checks the signature before it reads anything in the payload.
func Open(key ed25519.PublicKey, s contracts.SignedBundle) (contracts.PolicyBundle, error) {
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, signedMessage(s.Payload), s.Signature) {
		return contracts.PolicyBundle{}, ErrBadSignature
	}
	var b contracts.PolicyBundle
	if err := json.Unmarshal(s.Payload, &b, json.RejectUnknownMembers(true)); err != nil {
		return contracts.PolicyBundle{}, fmt.Errorf("decode policy bundle: %w", err)
	}
	return b, nil
}

// policySHA256 hashes everything except the lease times.
func policySHA256(b contracts.PolicyBundle) (string, error) {
	b.PolicySHA256, b.IssuedAt, b.LeaseExpiresAt = "", time.Time{}, time.Time{}
	data, err := json.Marshal(b, json.Deterministic(true)) // the settings of a secret are a map
	if err != nil {
		return "", fmt.Errorf("encode policy bundle: %w", err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// Holder keeps one tenant's current policy. Readers never block.
type Holder struct {
	tenant  contracts.TenantID
	key     ed25519.PublicKey
	current atomic.Pointer[Compiled]
}

func NewHolder(tenant contracts.TenantID, key ed25519.PublicKey) *Holder {
	return &Holder{tenant: tenant, key: key}
}

// Accept verifies a bundle and installs it if it is a newer version, or the same
// policy with a longer lease. A renewal keeps the compiled rules.
func (h *Holder) Accept(s contracts.SignedBundle) error {
	b, err := Open(h.key, s)
	if err != nil {
		return err
	}
	if b.TenantID != h.tenant {
		return ErrWrongTenant
	}
	var compiled *Compiled
	for {
		old := h.current.Load()
		var next *Compiled
		switch {
		case old == nil || b.Version > old.version:
			if compiled == nil {
				if compiled, err = Compile(b); err != nil {
					return err
				}
			}
			next = compiled
		case b.Version == old.version && b.PolicySHA256 == old.policySHA256 && b.LeaseExpiresAt.After(old.leaseExpiresAt):
			renewed := *old
			renewed.leaseExpiresAt = b.LeaseExpiresAt
			next = &renewed
		default:
			return ErrStaleBundle
		}
		if h.current.CompareAndSwap(old, next) {
			return nil
		}
	}
}

// Version returns the current policy's version, or 0 if there is none. It ignores the lease.
func (h *Holder) Version() int64 {
	if c := h.current.Load(); c != nil {
		return c.version
	}
	return 0
}

// Current returns the policy while its lease lasts.
func (h *Holder) Current(now time.Time) (*Compiled, error) {
	c := h.current.Load()
	if c == nil {
		return nil, ErrNoBundle
	}
	if !now.Before(c.leaseExpiresAt) {
		return nil, ErrLeaseExpired
	}
	return c, nil
}
