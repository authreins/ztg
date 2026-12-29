package contracts

import "maps"

// SecretRef points to a connector's secret. It never holds the secret itself, and it has the
// same shape for every provider.
type SecretRef struct {
	Provider SecretProvider `json:"provider"`
	// Name is the secret's name at its provider, such as an ARN or an environment variable.
	Name string `json:"name,omitempty"`
	// Settings are what else a provider needs to find the secret, such as the AWS role that may
	// read it. The provider refuses any that it does not know.
	Settings map[string]string `json:"settings,omitempty"`
	// ExternalID is the tenant's own ID, chosen by ZTG. A customer makes their vault ask for it,
	// so that no other tenant can point to their secret.
	ExternalID string `json:"external_id,omitempty"`
}

// Equal reports whether both point to the same secret in the same way.
func (r SecretRef) Equal(o SecretRef) bool {
	return r.Provider == o.Provider && r.Name == o.Name && r.ExternalID == o.ExternalID && maps.Equal(r.Settings, o.Settings)
}
