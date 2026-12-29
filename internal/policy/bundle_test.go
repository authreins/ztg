package policy

import (
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/authreins/ztg/pkg/contracts"
)

func TestSignAndOpen(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	otherPub, _, _ := ed25519.GenerateKey(nil)
	s := setup{packs: []string{pack("p", "stripe", refundRules)}}
	b, err := Build(s.source(t))
	if err != nil {
		t.Fatal(err)
	}
	signed, err := Sign(priv, b)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := Open(pub, signed)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Compile(opened)
	if err != nil {
		t.Fatal(err)
	}
	if d := c.Evaluate(testAgent, call("refund", cents(5001))); d.Effect != contracts.EffectRequireApproval {
		t.Errorf("policy changed across signing: %+v", d)
	}

	flipped := slices.Clone(signed.Payload)
	flipped[len(flipped)/2] ^= 1
	unknown := []byte(strings.Replace(string(signed.Payload), "{", `{"extra":1,`, 1))
	resign := func(p []byte) contracts.SignedBundle {
		return contracts.SignedBundle{Payload: p, Signature: ed25519.Sign(priv, signedMessage(p))}
	}
	for name, tt := range map[string]struct {
		pub ed25519.PublicKey
		in  contracts.SignedBundle
	}{
		"changed payload":        {pub, contracts.SignedBundle{Payload: flipped, Signature: signed.Signature}},
		"wrong key":              {otherPub, signed},
		"no key":                 {nil, signed},
		"no signature":           {pub, contracts.SignedBundle{Payload: signed.Payload}},
		"signed for another use": {pub, contracts.SignedBundle{Payload: signed.Payload, Signature: ed25519.Sign(priv, signed.Payload)}},
		"unknown field":          {pub, resign(unknown)},
	} {
		if _, err := Open(tt.pub, tt.in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// signedBundle builds and signs one version, after letting change edit the bundle.
func signedBundle(t *testing.T, key ed25519.PrivateKey, version int64, rules string, change func(*contracts.PolicyBundle)) contracts.SignedBundle {
	t.Helper()
	src := setup{packs: []string{pack("p", "stripe", rules)}}.source(t)
	src.Version = version
	b, err := Build(src)
	if err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(&b)
	}
	s, err := Sign(key, b)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

const otherRules = "rules:\n  - {id: r, category: access_surface, effect: ALLOW, tools: [x]}\n"

func extendLease(d time.Duration) func(*contracts.PolicyBundle) {
	return func(b *contracts.PolicyBundle) { b.LeaseExpiresAt = b.LeaseExpiresAt.Add(d) }
}

func TestHolderAccept(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, otherKey, _ := ed25519.GenerateKey(nil)
	tests := []struct {
		name string
		next contracts.SignedBundle
		want error
	}{
		{"newer version", signedBundle(t, priv, 3, otherRules, nil), nil},
		{"newer version with a shorter lease", signedBundle(t, priv, 3, otherRules, extendLease(-time.Minute)), nil},
		{"renewed lease", signedBundle(t, priv, 2, refundRules, extendLease(time.Minute)), nil},
		{"same bundle again", signedBundle(t, priv, 2, refundRules, nil), ErrStaleBundle},
		{"shorter lease", signedBundle(t, priv, 2, refundRules, extendLease(-time.Minute)), ErrStaleBundle},
		{"same version, different policy", signedBundle(t, priv, 2, otherRules, extendLease(time.Minute)), ErrStaleBundle},
		{"older version with a longer lease", signedBundle(t, priv, 1, refundRules, extendLease(time.Hour)), ErrStaleBundle},
		{"renewal signed by another key", signedBundle(t, otherKey, 2, refundRules, extendLease(time.Minute)), ErrBadSignature},
		{"newer version signed by another key", signedBundle(t, otherKey, 3, refundRules, nil), ErrBadSignature},
		{"another tenant", signedBundle(t, priv, 3, refundRules, func(b *contracts.PolicyBundle) { b.TenantID = contracts.NewTenantID() }), ErrWrongTenant},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := NewHolder(testTenant, pub)
			if err := h.Accept(signedBundle(t, priv, 2, refundRules, nil)); err != nil {
				t.Fatal(err)
			}
			before := h.current.Load()
			if err := h.Accept(tt.next); !errors.Is(err, tt.want) {
				t.Fatalf("Accept() = %v, want %v", err, tt.want)
			}
			if tt.want != nil && h.current.Load() != before {
				t.Error("a rejected bundle replaced the current one")
			}
		})
	}
}

func TestRenewalSkipsCompilation(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	h := NewHolder(testTenant, pub)
	if err := h.Accept(signedBundle(t, priv, 1, refundRules, nil)); err != nil {
		t.Fatal(err)
	}
	old, err := h.Current(testNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Accept(signedBundle(t, priv, 1, refundRules, extendLease(time.Hour))); err != nil {
		t.Fatal(err)
	}
	afterOldLease := testNow.Add(90 * time.Minute)
	renewed, err := h.Current(afterOldLease)
	if err != nil {
		t.Fatalf("policy expired despite the renewal: %v", err)
	}
	if renewed.agents[testAgent] != old.agents[testAgent] {
		t.Error("renewal compiled the policy again")
	}
	if !old.leaseExpiresAt.Equal(testNow.Add(time.Hour)) {
		t.Error("renewal changed a policy that callers may still hold")
	}
}

func TestHolderLease(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	h := NewHolder(testTenant, pub)
	if _, err := h.Current(testNow); !errors.Is(err, ErrNoBundle) {
		t.Errorf("empty holder: %v", err)
	}
	if err := h.Accept(signedBundle(t, priv, 1, refundRules, nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Current(testNow.Add(time.Hour - 1)); err != nil {
		t.Errorf("inside the lease: %v", err)
	}
	if _, err := h.Current(testNow.Add(time.Hour)); !errors.Is(err, ErrLeaseExpired) {
		t.Errorf("at lease expiry: %v, want ErrLeaseExpired", err)
	}
}

func TestHolderConcurrentAccept(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	h := NewHolder(testTenant, pub)
	var wg sync.WaitGroup
	for v := int64(1); v <= 10; v++ {
		for renewal := range 3 {
			s := signedBundle(t, priv, v, refundRules, extendLease(time.Duration(renewal)*time.Minute))
			wg.Go(func() { _ = h.Accept(s) })
		}
	}
	wg.Wait()
	c, err := h.Current(testNow)
	if err != nil {
		t.Fatal(err)
	}
	if c.Version() != 10 || !c.leaseExpiresAt.Equal(testNow.Add(time.Hour+2*time.Minute)) {
		t.Errorf("settled on version %d until %v, want version 10 with the longest lease", c.Version(), c.leaseExpiresAt)
	}
}

// TestPolicyHashOfSettings has enough settings that a random order would show.
func TestPolicyHashOfSettings(t *testing.T) {
	settings := map[string]string{}
	for _, name := range []string{"address", "role", "path", "field", "namespace", "mount"} {
		settings[name] = name
	}
	b := contracts.PolicyBundle{TenantID: contracts.NewTenantID(), Connectors: []contracts.Connector{{
		Kind: contracts.ConnectorMCP, Secret: contracts.SecretRef{Provider: contracts.SecretAWS, Settings: settings},
	}}}
	first, err := policySHA256(b)
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		if again, err := policySHA256(b); err != nil || again != first {
			t.Fatalf("the hash changed from %s to %s, %v", first, again, err)
		}
	}
	settings["path"] = "other"
	if other, _ := policySHA256(b); other == first {
		t.Error("another setting has the same hash")
	}
}

func TestPolicyHashIgnoresLease(t *testing.T) {
	hash := func(rules string, issued time.Time, lease time.Duration) string {
		src := setup{packs: []string{pack("p", "stripe", rules)}}.source(t)
		src.IssuedAt, src.Lease = issued, lease
		b, err := Build(src)
		if err != nil {
			t.Fatal(err)
		}
		return b.PolicySHA256
	}
	base := hash(refundRules, testNow, time.Hour)
	if got := hash(refundRules, testNow.Add(time.Hour), 2*time.Hour); got != base {
		t.Error("the same policy with another lease has a different hash")
	}
	if got := hash(otherRules, testNow, time.Hour); got == base {
		t.Error("different policies share a hash")
	}
}
