package login

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"net/mail"
	"strings"
	"unicode/utf8"

	"github.com/authreins/ztg/pkg/contracts"
)

const (
	minPasswordChars = 12
	maxPasswordBytes = 72 // all that bcrypt reads
	maxEmailBytes    = 254
)

func checkNewPassword(p string) error {
	switch {
	case utf8.RuneCountInString(p) < minPasswordChars:
		return ErrPasswordShort
	case len(p) > maxPasswordBytes:
		return ErrPasswordLong
	}
	return nil
}

// normalizeEmail returns the one spelling that is stored. Only ASCII is accepted, because
// two addresses that look the same must not be two users.
func normalizeEmail(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	for _, c := range []byte(s) {
		if c <= ' ' || c > '~' {
			return "", ErrInvalidEmail
		}
	}
	if a, err := mail.ParseAddress(s); err != nil || a.Address != s || len(s) > maxEmailBytes {
		return "", ErrInvalidEmail
	}
	return s, nil
}

// SetupCode returns the code that creates the first admin, such as "K7QF-29XM-4TRD". It is
// derived, so every replica prints the same one and none is stored. A new database has a new
// tenant ID and so a new code.
func SetupCode(master []byte, tenant contracts.TenantID) (string, error) {
	if tenant.IsZero() {
		return "", contracts.ErrInvalidID
	}
	b, err := hkdf.Key(sha256.New, master, nil, "authreins-ztg-v1-setup-code:"+tenant.String(), 10)
	if err != nil {
		return "", fmt.Errorf("derive the setup code: %w", err)
	}
	s := base32.StdEncoding.EncodeToString(b)
	return s[:4] + "-" + s[4:8] + "-" + s[8:12], nil
}
