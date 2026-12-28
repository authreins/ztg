package contracts

// SecretRef points to a connector's secret. It never holds the secret itself.
type SecretRef struct {
	Provider SecretProvider `json:"provider"`
	// Name is a secret ARN or an environment variable.
	Name string `json:"name,omitempty"`
	// RoleARN is the AWS role in the customer's account that may read the secret.
	RoleARN string `json:"role_arn,omitempty"`
	// ExternalID is the tenant's own ID in that role's trust policy, chosen by ZTG.
	ExternalID string `json:"external_id,omitempty"`
}
