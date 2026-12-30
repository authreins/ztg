package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/authreins/ztg/internal/auth/login"
	"github.com/authreins/ztg/internal/store/postgres/sqlcgen"
	"github.com/authreins/ztg/pkg/contracts"
)

var (
	_ login.Store = (*Store)(nil)

	// ErrLastAdmin reports an attempt to demote the only admin of a tenant.
	ErrLastAdmin = errors.New("a tenant must keep at least one admin")
)

func (s *Store) HasUsers(ctx context.Context) (has bool, err error) {
	err = s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		has, err = q.HasUsers(ctx, id)
		return err
	})
	return has, err
}

// EnsureUser finds a user by lowercase email in the context's tenant, or creates one without a
// local password. When initialRole is zero, the first user of a tenant becomes admin and later
// users become viewer.
func (s *Store) EnsureUser(ctx context.Context, email string, initialRole contracts.Role) (u login.User, created bool, err error) {
	err = s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		if _, err := q.LockPolicyState(ctx, id); err != nil {
			return fmt.Errorf("lock the tenant: %w", err)
		}
		if row, err := q.GetUserByEmail(ctx, sqlcgen.GetUserByEmailParams{TenantID: id, Email: email}); err == nil {
			u, err = consoleUser(row.ID, row.Email, row.Role)
			return err
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		role := initialRole
		if role == 0 {
			has, err := q.HasUsers(ctx, id)
			if err != nil {
				return err
			}
			if has {
				role = contracts.RoleViewer
			} else {
				role = contracts.RoleAdmin
			}
		}
		roleText, err := role.MarshalText()
		if err != nil {
			return err
		}
		u = login.User{ID: contracts.NewUserID(), Email: email, Role: role}
		if err := q.InsertUser(ctx, sqlcgen.InsertUserParams{TenantID: id, ID: u.ID, Email: email, Role: string(roleText)}); err != nil {
			return err
		}
		created = true
		return nil
	})
	return u, created, err
}

// ListUsers returns every user in the context's tenant, oldest first.
func (s *Store) ListUsers(ctx context.Context) (users []login.User, err error) {
	err = s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		rows, err := q.ListUsers(ctx, id)
		if err != nil {
			return err
		}
		users = make([]login.User, 0, len(rows))
		for _, row := range rows {
			u, err := consoleUser(row.ID, row.Email, row.Role)
			if err != nil {
				return err
			}
			users = append(users, u)
		}
		return nil
	})
	return users, err
}

// SetUserRole changes one user's role in the context's tenant. It refuses to demote the last
// admin of a tenant.
func (s *Store) SetUserRole(ctx context.Context, user contracts.UserID, role contracts.Role) error {
	roleText, err := role.MarshalText()
	if err != nil {
		return err
	}
	return s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		if _, err := q.LockPolicyState(ctx, id); err != nil {
			return fmt.Errorf("lock the tenant: %w", err)
		}
		row, err := q.GetUser(ctx, sqlcgen.GetUserParams{TenantID: id, ID: user})
		if err != nil {
			return noUser(err)
		}
		if row.Role == "admin" && role != contracts.RoleAdmin {
			admins, err := q.CountAdmins(ctx, id)
			if err != nil {
				return err
			}
			if admins <= 1 {
				return ErrLastAdmin
			}
		}
		n, err := q.UpdateUserRole(ctx, sqlcgen.UpdateUserRoleParams{TenantID: id, ID: user, Role: string(roleText)})
		if err != nil {
			return err
		}
		if n == 0 {
			return login.ErrNoUser
		}
		return nil
	})
}

func (s *Store) CreateFirstAdmin(ctx context.Context, u login.User, passwordHash string) error {
	role, err := u.Role.MarshalText()
	if err != nil {
		return err
	}
	return s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		// Two setups at once wait for each other here, so the second one sees the user.
		if _, err := q.LockPolicyState(ctx, id); err != nil {
			return fmt.Errorf("lock the tenant: %w", err)
		}
		has, err := q.HasUsers(ctx, id)
		if err != nil {
			return fmt.Errorf("look for users: %w", err)
		}
		if has {
			return login.ErrAlreadySetUp
		}
		return q.InsertUser(ctx, sqlcgen.InsertUserParams{TenantID: id, ID: u.ID, Email: u.Email, Role: string(role), PasswordHash: &passwordHash})
	})
}

func (s *Store) ConsoleUser(ctx context.Context, user contracts.UserID) (u login.User, err error) {
	err = s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		row, err := q.GetUser(ctx, sqlcgen.GetUserParams{TenantID: id, ID: user})
		if err != nil {
			return noUser(err)
		}
		u, err = consoleUser(row.ID, row.Email, row.Role)
		return err
	})
	return u, err
}

func (s *Store) Password(ctx context.Context, email string) (u login.User, hash string, err error) {
	err = s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		row, err := q.GetPassword(ctx, sqlcgen.GetPasswordParams{TenantID: id, Email: email})
		if err != nil {
			return noUser(err)
		}
		if row.PasswordHash == nil {
			return login.ErrNoUser
		}
		hash = *row.PasswordHash
		u, err = consoleUser(row.ID, row.Email, row.Role)
		return err
	})
	return u, hash, err
}

func (s *Store) CountTry(ctx context.Context, email string, now, ends time.Time) (tries int, until time.Time, err error) {
	err = s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		row, err := q.CountAttempt(ctx, sqlcgen.CountAttemptParams{TenantID: id, Email: email, Now: now, EndsAt: ends})
		if err != nil {
			return err
		}
		tries, until = int(row.Tries), row.EndsAt
		return q.DeleteOldAttempts(ctx, sqlcgen.DeleteOldAttemptsParams{TenantID: id, Now: now})
	})
	return tries, until, err
}

func (s *Store) StartSession(ctx context.Context, u login.User, passwordHash string, session login.Session, now time.Time) error {
	return s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		n, err := q.InsertSession(ctx, sqlcgen.InsertSessionParams{
			TenantID: id, UserID: u.ID, PasswordHash: &passwordHash, TokenSha256: session.Token[:], ExpiresAt: session.ExpiresAt,
		})
		if err != nil {
			return err
		}
		if n == 0 {
			return login.ErrBadCredentials
		}
		if err := q.DeleteAttempts(ctx, sqlcgen.DeleteAttemptsParams{TenantID: id, Email: u.Email}); err != nil {
			return err
		}
		return q.DeleteOldSessions(ctx, sqlcgen.DeleteOldSessionsParams{TenantID: id, Now: now})
	})
}

func (s *Store) SessionUser(ctx context.Context, token login.TokenHash, now time.Time) (user contracts.UserID, err error) {
	err = s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		user, err = q.GetSession(ctx, sqlcgen.GetSessionParams{TenantID: id, TokenSha256: token[:], Now: now})
		return noUser(err)
	})
	return user, err
}

func (s *Store) EndSession(ctx context.Context, token login.TokenHash) error {
	return s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		return q.DeleteSession(ctx, sqlcgen.DeleteSessionParams{TenantID: id, TokenSha256: token[:]})
	})
}

func (s *Store) ChangePassword(ctx context.Context, u login.User, oldHash, newHash string, keep login.TokenHash) error {
	return s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		n, err := q.SetPassword(ctx, sqlcgen.SetPasswordParams{TenantID: id, ID: u.ID, OldHash: &oldHash, NewHash: &newHash})
		if err != nil {
			return err
		}
		if n == 0 {
			return login.ErrBadCredentials
		}
		if err := q.DeleteOtherSessions(ctx, sqlcgen.DeleteOtherSessionsParams{TenantID: id, UserID: u.ID, Keep: keep[:]}); err != nil {
			return err
		}
		return q.DeleteAttempts(ctx, sqlcgen.DeleteAttemptsParams{TenantID: id, Email: u.Email})
	})
}

func noUser(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return login.ErrNoUser
	}
	return err
}

func consoleUser(id contracts.UserID, email, role string) (login.User, error) {
	u := login.User{ID: id, Email: email}
	err := u.Role.UnmarshalText([]byte(role))
	return u, err
}
