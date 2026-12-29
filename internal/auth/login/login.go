// Package login is the built-in console login: one tenant, bcrypt passwords and sessions
// that ztg-control stores and checks itself. The runtime plane does not import it.
package login

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/authreins/ztg/internal/tenant"
	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

const (
	SessionTTL = 12 * time.Hour
	// MaxTries passwords may be tried per email within TryWindow, right or wrong.
	MaxTries  = 10
	TryWindow = 15 * time.Minute

	defaultCost = 12
)

var (
	ErrBadCredentials = errors.New("email or password is wrong")
	ErrWrongCode      = errors.New("the setup code is wrong")
	ErrAlreadySetUp   = errors.New("this gateway already has an admin")
	ErrInvalidEmail   = errors.New("this is not a valid email address")
	ErrPasswordShort  = fmt.Errorf("the password needs at least %d characters", minPasswordChars)
	ErrPasswordLong   = fmt.Errorf("the password may have at most %d bytes", maxPasswordBytes)

	// ErrNoUser is how a Store says that a user does not exist.
	ErrNoUser = errors.New("no such user")
)

// TooManyTriesError means that not even the right password is accepted before Until.
type TooManyTriesError struct{ Until time.Time }

func (e *TooManyTriesError) Error() string { return "too many tries" }

// User is a person who may use the console.
type User struct {
	ID    contracts.UserID `json:"id"`
	Email string           `json:"email"`
	Role  contracts.Role   `json:"role"`
}

// TokenHash is all that is stored of a session token.
type TokenHash [sha256.Size]byte

// Session is a new sign-in to store.
type Session struct {
	Token     TokenHash
	ExpiresAt time.Time
}

// Store keeps users and sessions. Every call works on the context's tenant.
type Store interface {
	Users
	HasUsers(ctx context.Context) (bool, error)
	// CreateFirstAdmin returns ErrAlreadySetUp if there is a user. Of several calls at
	// once only one succeeds.
	CreateFirstAdmin(ctx context.Context, u User, passwordHash string) error
	// Password returns ErrNoUser also for a user without a password.
	Password(ctx context.Context, email string) (User, string, error)
	// CountTry adds one try, or starts over at one after the end of the last window.
	CountTry(ctx context.Context, email string, now, ends time.Time) (tries int, until time.Time, err error)
	// StartSession also forgets the user's tries. It returns ErrBadCredentials if
	// passwordHash is no longer the user's.
	StartSession(ctx context.Context, u User, passwordHash string, s Session, now time.Time) error
	// SessionUser returns ErrNoUser if there is no such session, or it has ended.
	SessionUser(ctx context.Context, token TokenHash, now time.Time) (contracts.UserID, error)
	EndSession(ctx context.Context, token TokenHash) error
	// ChangePassword also ends the user's other sessions and forgets their tries. It
	// returns ErrBadCredentials if oldHash is no longer the user's.
	ChangePassword(ctx context.Context, u User, oldHash, newHash string, keep TokenHash) error
}

// Users finds the people who may use the console, however they signed in.
type Users interface {
	// ConsoleUser returns ErrNoUser if the user does not exist.
	ConsoleUser(ctx context.Context, id contracts.UserID) (User, error)
}

// Config sets up a local login. Every field but Cost is required.
type Config struct {
	Tenant contracts.TenantID
	Store  Store
	// SetupCode proves access to the server while there is no user yet.
	SetupCode string
	// PublicURL is where browsers open the console. Over https the session cookie is
	// never sent unencrypted.
	PublicURL string
	Log       *slog.Logger
	Now       func() time.Time
	// Cost is the bcrypt cost. Only tests should lower it.
	Cost int
}

// Local is the built-in ext.AuthProvider.
type Local struct {
	Config
	origin string
	secure bool
	// decoy is compared with when a user does not exist, so that takes as long.
	decoy []byte
	// slots bounds how many passwords are hashed at once, because hashing is slow by
	// design and would otherwise let a flood of tries take every CPU.
	slots chan struct{}
}

var _ ext.AuthProvider = (*Local)(nil)

func New(cfg Config) (*Local, error) {
	u, err := url.Parse(cfg.PublicURL)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("the public URL %q must start with https:// or http://", cfg.PublicURL)
	}
	if cfg.Tenant.IsZero() || cfg.Store == nil || normalizeCode(cfg.SetupCode) == "" || cfg.Log == nil || cfg.Now == nil {
		return nil, errors.New("the local login is not fully configured")
	}
	cfg.Cost = cmp.Or(cfg.Cost, defaultCost)
	decoy, err := bcrypt.GenerateFromPassword([]byte(rand.Text()), cfg.Cost)
	if err != nil {
		return nil, fmt.Errorf("prepare the local login: %w", err)
	}
	return &Local{
		Config: cfg, origin: u.Scheme + "://" + u.Host, secure: u.Scheme == "https",
		decoy: decoy, slots: make(chan struct{}, max(1, runtime.GOMAXPROCS(0)/2)),
	}, nil
}

// Token is a session token as the browser holds it. It must never be logged or stored.
type Token string

// Format hides the token, whatever the verb.
func (Token) Format(f fmt.State, _ rune) { _, _ = fmt.Fprint(f, "Token(hidden)") }

func (t Token) hash() TokenHash { return sha256.Sum256([]byte(t)) }

// Login checks a password and starts a session.
func (l *Local) Login(ctx context.Context, email, password string) (User, Token, time.Time, error) {
	ctx = tenant.NewContext(ctx, l.Tenant)
	email, err := normalizeEmail(email)
	if err != nil {
		return User{}, "", time.Time{}, ErrBadCredentials // nobody can have this email
	}
	u, hash, err := l.checkPassword(ctx, email, password)
	if err != nil {
		return User{}, "", time.Time{}, err
	}
	token, expires, err := l.start(ctx, u, hash)
	return u, token, expires, err
}

// checkPassword counts the try before it looks at the password. Counting afterwards would
// let many parallel tries through before the first one is counted.
func (l *Local) checkPassword(ctx context.Context, email, password string) (User, string, error) {
	now := l.Now()
	tries, until, err := l.Store.CountTry(ctx, email, now, now.Add(TryWindow))
	if err != nil {
		return User{}, "", fmt.Errorf("count the try: %w", err)
	}
	if tries > MaxTries {
		return User{}, "", &TooManyTriesError{Until: until}
	}
	u, hash, err := l.Store.Password(ctx, email)
	known := err == nil
	if err != nil && !errors.Is(err, ErrNoUser) {
		return User{}, "", fmt.Errorf("read the password: %w", err)
	}
	compare := []byte(hash)
	if !known {
		compare = l.decoy
	}
	release, err := l.slot(ctx)
	if err != nil {
		return User{}, "", err
	}
	defer release()
	// bcrypt ignores everything after 72 bytes when it compares, so a longer password
	// must be refused here.
	ok := bcrypt.CompareHashAndPassword(compare, []byte(password)) == nil
	if !ok || !known || len(password) > maxPasswordBytes {
		return User{}, "", ErrBadCredentials
	}
	return u, hash, nil
}

func (l *Local) start(ctx context.Context, u User, hash string) (Token, time.Time, error) {
	now := l.Now()
	token, expires := Token(rand.Text()+rand.Text()), now.Add(SessionTTL)
	if err := l.Store.StartSession(ctx, u, hash, Session{Token: token.hash(), ExpiresAt: expires}, now); err != nil {
		return "", time.Time{}, fmt.Errorf("start the session: %w", err)
	}
	return token, expires, nil
}

// NeedsSetup reports whether the first admin is still missing.
func (l *Local) NeedsSetup(ctx context.Context) (bool, error) {
	has, err := l.Store.HasUsers(tenant.NewContext(ctx, l.Tenant))
	return !has, err
}

// Setup creates the first admin and signs them in.
func (l *Local) Setup(ctx context.Context, code, email, password string) (User, Token, time.Time, error) {
	ctx = tenant.NewContext(ctx, l.Tenant)
	fail := func(err error) (User, Token, time.Time, error) { return User{}, "", time.Time{}, err }
	if subtle.ConstantTimeCompare([]byte(normalizeCode(code)), []byte(normalizeCode(l.SetupCode))) != 1 {
		return fail(ErrWrongCode)
	}
	email, err := normalizeEmail(email)
	if err != nil {
		return fail(err)
	}
	hash, err := l.hash(ctx, password)
	if err != nil {
		return fail(err)
	}
	u := User{ID: contracts.NewUserID(), Email: email, Role: contracts.RoleAdmin}
	if err := l.Store.CreateFirstAdmin(ctx, u, hash); err != nil {
		return fail(err)
	}
	token, expires, err := l.start(ctx, u, hash)
	return u, token, expires, err
}

// ChangePassword needs the current password, so that a session left open is not enough. It
// ends every other session of the user.
func (l *Local) ChangePassword(ctx context.Context, u User, token Token, current, next string) error {
	ctx = tenant.NewContext(ctx, l.Tenant)
	if err := checkNewPassword(next); err != nil {
		return err
	}
	_, old, err := l.checkPassword(ctx, u.Email, current)
	if err != nil {
		return err
	}
	hash, err := l.hash(ctx, next)
	if err != nil {
		return err
	}
	return l.Store.ChangePassword(ctx, u, old, hash, token.hash())
}

// ResetPassword gives a user a new random password and returns it. It also ends all their
// sessions and forgets their tries. It asks for no proof, so only a command on the server
// may call it. The context must hold the tenant. A cost of 0 means the default.
func ResetPassword(ctx context.Context, store Store, email string, cost int) (string, error) {
	email, err := normalizeEmail(email)
	if err != nil {
		return "", err
	}
	u, old, err := store.Password(ctx, email)
	if err != nil {
		return "", err
	}
	password := rand.Text()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), cmp.Or(cost, defaultCost))
	if err != nil {
		return "", fmt.Errorf("hash the password: %w", err)
	}
	// No session has the zero token, so none is kept.
	if err := store.ChangePassword(ctx, u, old, string(hash), TokenHash{}); err != nil {
		return "", err
	}
	return password, nil
}

// Logout ends a session. Ending one that does not exist is fine.
func (l *Local) Logout(ctx context.Context, token Token) error {
	return l.Store.EndSession(tenant.NewContext(ctx, l.Tenant), token.hash())
}

// Authenticate finds the user of the request's session cookie.
func (l *Local) Authenticate(r *http.Request) (ext.Identity, error) {
	token := l.token(r)
	if token == "" {
		return ext.Identity{}, ext.ErrUnauthenticated
	}
	id, err := l.Store.SessionUser(tenant.NewContext(r.Context(), l.Tenant), token.hash(), l.Now())
	if errors.Is(err, ErrNoUser) {
		return ext.Identity{}, ext.ErrUnauthenticated
	}
	if err != nil {
		return ext.Identity{}, fmt.Errorf("read the session: %w", err)
	}
	return ext.Identity{Tenant: l.Tenant, User: id}, nil
}

func (l *Local) hash(ctx context.Context, password string) (string, error) {
	if err := checkNewPassword(password); err != nil {
		return "", err
	}
	release, err := l.slot(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), l.Cost)
	if err != nil {
		return "", fmt.Errorf("hash the password: %w", err)
	}
	return string(hash), nil
}

func (l *Local) slot(ctx context.Context) (release func(), err error) {
	select {
	case l.slots <- struct{}{}:
		return func() { <-l.slots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func normalizeCode(s string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(s))
}
