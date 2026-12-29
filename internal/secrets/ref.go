package secrets

import (
	"errors"
	"slices"

	"github.com/authreins/ztg/pkg/contracts"
)

// checkSettings refuses settings that a provider does not know. It does not repeat them,
// because people paste the key itself.
func checkSettings(ref contracts.SecretRef, known ...string) error {
	for name := range ref.Settings {
		if !slices.Contains(known, name) {
			return errors.New("the place of the secret has a setting that does not belong there")
		}
	}
	return nil
}
