package auth

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

func TestDeriveKeys(t *testing.T) {
	a, again, b := mustKeys(strings.Repeat("k", 32)), mustKeys(strings.Repeat("k", 32)), mustKeys(strings.Repeat("x", 32))
	seen := map[string]bool{}
	for _, k := range []SigningKey{a.JWT, a.Policy, a.HITL, a.Audit, b.JWT, b.Policy, b.HITL, b.Audit} {
		if len(k.ID) != 32 || seen[k.ID] || seen[string(k.private)] {
			t.Errorf("key %q is malformed or repeated", k.ID)
		}
		seen[k.ID], seen[string(k.private)] = true, true
	}
	if !a.JWT.private.Equal(again.JWT.private) || a.JWT.ID != again.JWT.ID {
		t.Error("the same master key gave different keys")
	}
	// A changed derivation would invalidate every token and audit signature in use. The
	// expected value was computed with OpenSSL.
	if got, want := hex.EncodeToString(a.JWT.Public().key), "0d8d4ee6ab524bbcae5af634a877ab9124103db63ee18c9611071853e33ab81f"; got != want {
		t.Errorf("derived JWT key = %s, want %s", got, want)
	}
}

func TestParseMasterKey(t *testing.T) {
	good := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	if key, err := ParseMasterKey(good); err != nil || string(key) != strings.Repeat("k", 32) {
		t.Errorf("ParseMasterKey = %q, %v", key, err)
	}
	for name, bad := range map[string]string{
		"empty":     "",
		"short":     base64.StdEncoding.EncodeToString([]byte("too short")),
		"long":      base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 33))),
		"password":  "correct horse battery staple",
		"all zeros": base64.StdEncoding.EncodeToString(make([]byte, 32)),
	} {
		_, err := ParseMasterKey(bad)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if bad != "" && strings.Contains(err.Error(), bad) {
			t.Errorf("%s: the error repeats the key: %v", name, err)
		}
	}
	if _, err := DeriveKeys([]byte("short")); err == nil {
		t.Error("DeriveKeys accepted a short master key")
	}
}

func TestPrivateKeysDoNotPrint(t *testing.T) {
	keys := mustKeys(strings.Repeat("k", 32))
	secret := keys.JWT.private
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
		out := fmt.Sprintf(format, keys)
		if want := fmt.Sprintf("SigningKey(%s)", keys.JWT.ID); !strings.Contains(out, want) {
			t.Errorf("%s does not name the key: %s", format, out)
		}
		start := []byte(secret[:8])
		for _, leak := range []string{string(start), hex.EncodeToString(start), strings.Trim(fmt.Sprint([8]byte(start)), "[]")} {
			if strings.Contains(out, leak) {
				t.Errorf("%s prints the private key: %s", format, out)
			}
		}
	}
}
