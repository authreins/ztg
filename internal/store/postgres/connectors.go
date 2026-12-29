package postgres

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/internal/store/postgres/sqlcgen"
	"github.com/authreins/ztg/pkg/contracts"
)

var (
	ErrConnectorExists = errors.New("a connector with this slug already exists")
	ErrProfileInUse    = errors.New("a connector still uses this profile")
	// ErrConnectorChanged means that a connector got another address in the meantime.
	ErrConnectorChanged = errors.New("the connector has changed in the meantime, so list its tools again")
)

// Connector is the draft of one connector. It takes effect when a policy is published.
type Connector struct {
	Slug    string
	Kind    contracts.ConnectorKind
	BaseURL string
	// Profile is the name of one of the tenant's own Connector Profiles or of a built-in
	// one, or empty.
	Profile string
	// Secret has no external ID here. See ExternalID.
	Secret               contracts.SecretRef
	Lockfile             policy.Lockfile
	CreatedAt, UpdatedAt time.Time
}

// Connectors returns every connector, by slug.
func (s *Store) Connectors(ctx context.Context) (all []Connector, err error) {
	err = s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		all, err = listConnectors(ctx, id, q, "")
		return err
	})
	return all, err
}

// Connector returns one connector, or ErrNotFound.
func (s *Store) Connector(ctx context.Context, slug string) (Connector, error) {
	if slug == "" {
		return Connector{}, ErrNotFound
	}
	var found []Connector
	err := s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) (err error) {
		found, err = listConnectors(ctx, id, q, slug)
		return err
	})
	if err == nil && len(found) == 0 {
		err = ErrNotFound
	}
	if err != nil {
		return Connector{}, err
	}
	return found[0], nil
}

func listConnectors(ctx context.Context, id contracts.TenantID, q *sqlcgen.Queries, slug string) ([]Connector, error) {
	rows, err := q.ListConnectors(ctx, sqlcgen.ListConnectorsParams{TenantID: id, Slug: slug})
	if err != nil {
		return nil, fmt.Errorf("read connectors: %w", err)
	}
	all := make([]Connector, len(rows))
	for i, r := range rows {
		c := Connector{
			Slug: r.Slug, BaseURL: r.BaseUrl, Profile: value(r.Profile), CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
			Secret: contracts.SecretRef{Name: value(r.SecretRef), Settings: r.SecretSettings},
		}
		if err := errors.Join(
			c.Kind.UnmarshalText([]byte(r.Kind)), c.Secret.Provider.UnmarshalText([]byte(r.SecretProvider)), json.Unmarshal(r.LockfileJson, &c.Lockfile),
		); err != nil {
			return nil, fmt.Errorf("read connector %s: %w", r.Slug, err)
		}
		all[i] = c
	}
	return all, nil
}

// settings is never nil, which would be saved as null.
func settings(ref contracts.SecretRef) map[string]string {
	if ref.Settings == nil {
		return map[string]string{}
	}
	return ref.Settings
}

// CreateConnector adds a connector whose tools are not listed yet.
func (s *Store) CreateConnector(ctx context.Context, c Connector) error {
	kind, err1 := c.Kind.MarshalText()
	provider, err2 := c.Secret.Provider.MarshalText()
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	err := s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		return q.InsertConnector(ctx, sqlcgen.InsertConnectorParams{
			TenantID: id, Slug: c.Slug, Kind: string(kind), BaseUrl: c.BaseURL, Profile: optional(c.Profile),
			SecretProvider: string(provider), SecretRef: optional(c.Secret.Name), SecretSettings: settings(c.Secret),
		})
	})
	if violates(err, "connectors_tenant_id_slug_key") {
		return ErrConnectorExists
	}
	return err
}

// UpdateConnector changes everything but the kind, or returns ErrNotFound. With another
// address, the connector loses its approved tools.
func (s *Store) UpdateConnector(ctx context.Context, c Connector) error {
	provider, err := c.Secret.Provider.MarshalText()
	if err != nil {
		return err
	}
	return s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		n, err := q.UpdateConnector(ctx, sqlcgen.UpdateConnectorParams{
			TenantID: id, Slug: c.Slug, BaseUrl: c.BaseURL, Profile: optional(c.Profile),
			SecretProvider: string(provider), SecretRef: optional(c.Secret.Name), SecretSettings: settings(c.Secret),
		})
		return changed(n, err)
	})
}

// DeleteConnector removes a connector. Rules that name it then match nothing.
func (s *Store) DeleteConnector(ctx context.Context, slug string) error {
	return s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		n, err := q.DeleteConnector(ctx, sqlcgen.DeleteConnectorParams{TenantID: id, Slug: slug})
		return changed(n, err)
	})
}

// ChangeLockfile saves what change makes of the lockfile, unless it returns an error. The
// connector must still have the address that baseURL says.
func (s *Store) ChangeLockfile(ctx context.Context, slug, baseURL string, change func(*policy.Lockfile) error) error {
	return s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		row, err := q.LockConnector(ctx, sqlcgen.LockConnectorParams{TenantID: id, Slug: slug})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("lock connector: %w", err)
		}
		if row.BaseUrl != baseURL {
			return ErrConnectorChanged
		}
		var l policy.Lockfile
		if err := json.Unmarshal(row.LockfileJson, &l); err != nil {
			return fmt.Errorf("read lockfile: %w", err)
		}
		if err := change(&l); err != nil {
			return err
		}
		data, err := json.Marshal(l)
		if err != nil {
			return fmt.Errorf("encode lockfile: %w", err)
		}
		return q.SetLockfile(ctx, sqlcgen.SetLockfileParams{TenantID: id, Slug: slug, LockfileJson: data})
	})
}

// ExternalID is what the tenant's vaults must ask for, so that no other tenant can use them.
func (s *Store) ExternalID(ctx context.Context) (external string, err error) {
	err = s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		external, err = q.GetExternalID(ctx, id)
		return err
	})
	return external, err
}

// TenantSlug is the tenant's part of the addresses that agents use.
func (s *Store) TenantSlug(ctx context.Context) (slug string, err error) {
	err = s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		slug, err = q.GetTenantSlug(ctx, id)
		return err
	})
	return slug, err
}

// Profile is a Connector Profile that the tenant has written itself.
type Profile struct {
	Name      string
	Source    string
	UpdatedAt time.Time
}

// Profiles returns every profile of the tenant's own, by name.
func (s *Store) Profiles(ctx context.Context) (all []Profile, err error) {
	err = s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		all, err = listProfiles(ctx, id, q, "")
		return err
	})
	return all, err
}

// Profile returns one profile of the tenant's own, or ErrNotFound.
func (s *Store) Profile(ctx context.Context, name string) (Profile, error) {
	if name == "" {
		return Profile{}, ErrNotFound
	}
	var found []Profile
	err := s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) (err error) {
		found, err = listProfiles(ctx, id, q, name)
		return err
	})
	if err == nil && len(found) == 0 {
		err = ErrNotFound
	}
	if err != nil {
		return Profile{}, err
	}
	return found[0], nil
}

func listProfiles(ctx context.Context, id contracts.TenantID, q *sqlcgen.Queries, name string) ([]Profile, error) {
	rows, err := q.ListProfiles(ctx, sqlcgen.ListProfilesParams{TenantID: id, Name: name})
	if err != nil {
		return nil, fmt.Errorf("read connector profiles: %w", err)
	}
	all := make([]Profile, len(rows))
	for i, r := range rows {
		all[i] = Profile{Name: r.Name, Source: r.SourceYaml, UpdatedAt: r.UpdatedAt}
	}
	return all, nil
}

// SaveProfile adds or replaces a profile. name must be the one inside source.
func (s *Store) SaveProfile(ctx context.Context, name, source string) error {
	return s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		return q.SaveProfile(ctx, sqlcgen.SaveProfileParams{TenantID: id, Name: name, SourceYaml: source})
	})
}

// DeleteProfile returns ErrProfileInUse while a connector uses the profile.
func (s *Store) DeleteProfile(ctx context.Context, name string) error {
	return s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		n, err := q.DeleteProfile(ctx, sqlcgen.DeleteProfileParams{TenantID: id, Name: name})
		if err := changed(n, err); err != nil {
			return err
		}
		used, err := q.ProfileInUse(ctx, sqlcgen.ProfileInUseParams{TenantID: id, Name: name})
		if err == nil && used {
			err = ErrProfileInUse
		}
		return err
	})
}

// draftConnectors is what a policy bundle says about the connectors. builtin holds ZTG's own
// profiles.
func draftConnectors(ctx context.Context, id contracts.TenantID, q *sqlcgen.Queries, builtin map[string][]byte) ([]contracts.Connector, error) {
	saved, err := listConnectors(ctx, id, q, "")
	if err != nil || len(saved) == 0 {
		return nil, err
	}
	external, err := q.GetExternalID(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("read external ID: %w", err)
	}
	own, err := listProfiles(ctx, id, q, "")
	if err != nil {
		return nil, err
	}
	sources := map[string]string{}
	for _, p := range own {
		sources[p.Name] = p.Source
	}
	var all []contracts.Connector
	for _, c := range saved {
		out := contracts.Connector{Slug: c.Slug, Kind: c.Kind, BaseURL: c.BaseURL, Secret: c.Secret, Tools: c.Lockfile.Approvals()}
		out.Secret.ExternalID = external
		if c.Profile != "" {
			if out.Profile = cmp.Or(sources[c.Profile], string(builtin[c.Profile])); out.Profile == "" {
				return nil, fmt.Errorf("%w: connector %s: there is no profile %s", ErrBadDraft, c.Slug, c.Profile)
			}
		}
		all = append(all, out)
	}
	return all, nil
}
