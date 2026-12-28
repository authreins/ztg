package auth

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

const masterKeyBytes = 32

// ParseMasterKey reads ZTG_MASTER_KEY: 32 random bytes in base64, as printed by
// `openssl rand -base64 32`.
func ParseMasterKey(s string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(key) != masterKeyBytes || [masterKeyBytes]byte(key) == [masterKeyBytes]byte{} {
		// The value must stay out of the message, because errors get logged.
		return nil, errors.New("the master key must be 32 random bytes in base64, such as from `openssl rand -base64 32`")
	}
	return key, nil
}

// Keys are the four signing keys that ztg-control derives from its master key. Only
// their public halves may leave it, and the runtime needs all but Audit.
type Keys struct{ JWT, Policy, HITL, Audit SigningKey }

// DeriveKeys gives each purpose its own key, so a signature made for one is never valid
// for another.
func DeriveKeys(master []byte) (Keys, error) {
	if len(master) != masterKeyBytes {
		return Keys{}, fmt.Errorf("the master key has %d bytes, want %d", len(master), masterKeyBytes)
	}
	var keys Keys
	for purpose, dst := range map[string]*SigningKey{"jwt": &keys.JWT, "policy": &keys.Policy, "hitl": &keys.HITL, "audit": &keys.Audit} {
		seed, err := hkdf.Key(sha256.New, master, nil, "authreins-ztg-v1-"+purpose, ed25519.SeedSize)
		if err != nil {
			return Keys{}, fmt.Errorf("derive the %s key: %w", purpose, err)
		}
		dst.private = ed25519.NewKeyFromSeed(seed)
		dst.ID = keyID(dst.private.Public().(ed25519.PublicKey))
	}
	return keys, nil
}

// SigningKey is a private key and the ID that its signatures carry.
type SigningKey struct {
	ID      string
	private ed25519.PrivateKey
}

// Private returns the key for signing. It must never be logged or stored.
func (k SigningKey) Private() ed25519.PrivateKey { return k.private }

func (k SigningKey) Public() PublicKey {
	return PublicKey{ID: k.ID, key: k.private.Public().(ed25519.PublicKey)}
}

// Format prints only the ID, whatever the verb, so a logged key gives nothing away.
func (k SigningKey) Format(f fmt.State, _ rune) { _, _ = fmt.Fprintf(f, "SigningKey(%s)", k.ID) }

// PublicKey checks signatures.
type PublicKey struct {
	ID  string
	key ed25519.PublicKey
}

func (k PublicKey) Key() ed25519.PublicKey { return k.key }

// keyID names a key after its public half.
func keyID(key ed25519.PublicKey) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:16])
}
