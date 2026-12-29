// Package secrets fetches a connector's secret at the moment of a call, from AWS
// Secrets Manager, the local environment or the mock sandbox. It never persists or
// logs a secret.
//
// To add another vault:
//
//  1. Name it in pkg/contracts/enums.go, at the end of the SecretProvider list.
//  2. Write its Provider in a file of its own here, like aws.go. What it needs besides the
//     secret's name goes into SecretRef.Settings, and it refuses settings that it does not know.
//     If the vault can demand it, tie the login to SecretRef.ExternalID. If the tenant enters the
//     vault's address, reach it only through proxy.NewClient, which keeps tenants out of the
//     private network.
//  3. Add it to NewRouter, and to the pointers in TestProviders.
//  4. Extend the constraint secret_ref_is_a_pointer in a new migration. It is what keeps a pasted
//     key out of the database if everything else fails.
//  5. Describe it to people in apps/web/lib/vaults.ts.
//
// Nothing else knows the providers apart.
package secrets
