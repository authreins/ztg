package auth

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/authreins/ztg/pkg/contracts"
)

func TestPermit(t *testing.T) {
	keys, err := DeriveKeys(bytes.Repeat([]byte{7}, masterKeyBytes))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	call := Permit{
		Tenant: contracts.NewTenantID(), Approval: contracts.NewApprovalID(), Reservation: contracts.NewReservationID(), Agent: contracts.NewAgentID(),
		Connector: "stripe-api", Tool: "create_refund", ArgsSHA256: "ab", ExpiresAt: at.Add(time.Minute),
	}
	signed, err := SignPermit(keys.HITL, call)
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		key    PublicKey
		permit []byte
		edit   func(*Permit)
		now    time.Time
		ok     bool
	}{
		"valid":                     {ok: true},
		"expiry unknown to runtime": {edit: func(p *Permit) { p.ExpiresAt = time.Time{} }, ok: true},
		"last moment":               {now: at.Add(time.Minute - 1), ok: true},
		"expired":                   {now: at.Add(time.Minute)},
		"another key":               {key: keys.JWT.Public()},
		"no key":                    {key: PublicKey{ID: "x"}},
		"changed":                   {permit: bytes.Replace(signed, []byte(`"payload":"`), []byte(`"payload":"AAAA`), 1)},
		"empty":                     {permit: []byte{}},
		"another tenant":            {edit: func(p *Permit) { p.Tenant = contracts.NewTenantID() }},
		"another approval":          {edit: func(p *Permit) { p.Approval = contracts.NewApprovalID() }},
		"another reservation":       {edit: func(p *Permit) { p.Reservation = contracts.NewReservationID() }},
		"another agent":             {edit: func(p *Permit) { p.Agent = contracts.NewAgentID() }},
		"another connector":         {edit: func(p *Permit) { p.Connector = "stripe" }},
		"another tool":              {edit: func(p *Permit) { p.Tool = "create_payout" }},
		"other arguments":           {edit: func(p *Permit) { p.ArgsSHA256 = "ac" }},
	} {
		t.Run(name, func(t *testing.T) {
			want := call
			if tt.edit != nil {
				tt.edit(&want)
			}
			if tt.key.ID == "" {
				tt.key = keys.HITL.Public()
			}
			if tt.permit == nil {
				tt.permit = signed
			}
			if tt.now.IsZero() {
				tt.now = at
			}
			if err := VerifyPermit(tt.key, tt.permit, want, tt.now); tt.ok != (err == nil) || err != nil && !errors.Is(err, ErrInvalidPermit) {
				t.Errorf("VerifyPermit = %v, want ok = %t", err, tt.ok)
			}
		})
	}
}

// A signature that the HITL key made for something else must not pass as a permit.
func TestPermitSignatureHasItsOwnPrefix(t *testing.T) {
	if !bytes.HasPrefix(permitMessage(nil), []byte("ztg-hitl-permit-v1\x00")) {
		t.Error("the permit prefix changed, so older permits are no longer valid")
	}
}
