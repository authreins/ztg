package login

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"mime"
	"net/http"
	"strconv"
	"time"

	"github.com/authreins/ztg/internal/tenant"
	"github.com/authreins/ztg/pkg/ext"
)

const maxBodyBytes = 4 << 10

type signIn struct {
	User      User      `json:"user"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Handler serves the local login under /api/v1/auth/.
func (l *Local) Handler() (http.Handler, error) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/auth/setup", func(w http.ResponseWriter, r *http.Request) {
		needed, err := l.NeedsSetup(r.Context())
		if err != nil {
			l.fail(w, r, err)
			return
		}
		reply(w, http.StatusOK, map[string]bool{"required": needed})
	})
	mux.HandleFunc("POST /api/v1/auth/setup", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Code, Email, Password string }
		if !decode(w, r, &in) {
			return
		}
		u, token, expires, err := l.Setup(r.Context(), in.Code, in.Email, in.Password)
		if err != nil {
			l.fail(w, r, err)
			return
		}
		l.Log.InfoContext(r.Context(), "first_admin_created", "user_id", u.ID)
		l.setCookie(w, token, expires)
		reply(w, http.StatusCreated, signIn{u, expires})
	})
	mux.HandleFunc("POST /api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Email, Password string }
		if !decode(w, r, &in) {
			return
		}
		u, token, expires, err := l.Login(r.Context(), in.Email, in.Password)
		if err != nil {
			l.fail(w, r, err)
			return
		}
		l.Log.InfoContext(r.Context(), "login_ok", "user_id", u.ID)
		l.setCookie(w, token, expires)
		reply(w, http.StatusOK, signIn{u, expires})
	})
	mux.HandleFunc("POST /api/v1/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		if token := l.token(r); token != "" {
			if err := l.Logout(r.Context(), token); err != nil {
				l.fail(w, r, err)
				return
			}
		}
		l.setCookie(w, "", time.Unix(1, 0))
		w.WriteHeader(http.StatusNoContent)
	})
	mux.Handle("POST /api/v1/auth/password", Require(l, l.Store, l.Log, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Current, New string }
		if !decode(w, r, &in) {
			return
		}
		u, _ := UserFrom(r.Context())
		if err := l.ChangePassword(r.Context(), u, l.token(r), in.Current, in.New); err != nil {
			l.fail(w, r, err)
			return
		}
		l.Log.InfoContext(r.Context(), "password_changed", "user_id", u.ID)
		w.WriteHeader(http.StatusNoContent)
	})))
	mux.Handle("GET /api/v1/auth/session", Require(l, l.Store, l.Log, http.HandlerFunc(ShowUser)))

	// The console may reach this API through its own server, which changes the Host header.
	csrf := http.NewCrossOriginProtection()
	if err := csrf.AddTrustedOrigin(l.origin); err != nil {
		return nil, err
	}
	csrf.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		replyError(w, http.StatusForbidden, "CROSS_ORIGIN", "This request came from another site.")
	}))
	return noStore(csrf.Handler(mux)), nil
}

// ShowUser answers with the signed-in user. It must run behind Require.
func ShowUser(w http.ResponseWriter, r *http.Request) {
	u, _ := UserFrom(r.Context())
	reply(w, http.StatusOK, map[string]User{"user": u})
}

type userKey struct{}

// UserFrom returns the user that Require found.
func UserFrom(ctx context.Context) (User, bool) {
	u, ok := ctx.Value(userKey{}).(User)
	return u, ok
}

// Require lets only signed-in users through, whatever the provider, and puts the user and
// their tenant in the context. The role is read again for every request, so a change to it
// takes effect at once.
func Require(p ext.AuthProvider, users Users, log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := p.Authenticate(r)
		ctx := tenant.NewContext(r.Context(), id.Tenant)
		var u User
		if err == nil {
			if id.Tenant.IsZero() || id.User.IsZero() {
				err = ext.ErrUnauthenticated
			} else {
				u, err = users.ConsoleUser(ctx, id.User)
			}
		}
		switch {
		case errors.Is(err, ext.ErrUnauthenticated), errors.Is(err, ErrNoUser):
			replyError(w, http.StatusUnauthorized, "UNAUTHENTICATED", "Sign in first.")
		case err != nil:
			log.ErrorContext(r.Context(), "auth_failed", "error", err)
			replyError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Signing in does not work right now. Try again later.")
		default:
			next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, userKey{}, u)))
		}
	})
}

// fail answers with a message for a known error, and logs any other.
func (l *Local) fail(w http.ResponseWriter, r *http.Request, err error) {
	if e, ok := errors.AsType[*TooManyTriesError](err); ok {
		l.Log.WarnContext(r.Context(), "login_locked")
		seconds := max(1, int(math.Ceil(e.Until.Sub(l.Now()).Seconds())))
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		reply(w, http.StatusTooManyRequests, map[string]any{"error": map[string]any{
			"code": "TOO_MANY_TRIES", "message": "Too many tries.", "retry_after_seconds": seconds,
		}})
		return
	}
	for _, k := range []struct {
		err    error
		status int
		code   string
		text   string
	}{
		{ErrBadCredentials, http.StatusUnauthorized, "BAD_CREDENTIALS", "Email or password is wrong."},
		{ErrWrongCode, http.StatusForbidden, "WRONG_SETUP_CODE", "The setup code is wrong."},
		{ErrAlreadySetUp, http.StatusConflict, "ALREADY_SET_UP", "This gateway already has an admin. Sign in instead."},
		{ErrInvalidEmail, http.StatusUnprocessableEntity, "INVALID_EMAIL", "Enter a valid email address."},
		{ErrPasswordShort, http.StatusUnprocessableEntity, "PASSWORD_TOO_SHORT", "Use at least 12 characters."},
		{ErrPasswordLong, http.StatusUnprocessableEntity, "PASSWORD_TOO_LONG", "Use at most 72 characters. Accents and symbols can count as more than one."},
	} {
		if errors.Is(err, k.err) {
			l.Log.WarnContext(r.Context(), "login_refused", "code", k.code)
			replyError(w, k.status, k.code, k.text)
			return
		}
	}
	l.Log.ErrorContext(r.Context(), "login_failed", "error", err)
	replyError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Signing in does not work right now. Try again later.")
}

// cookieName has the __Host- prefix over https: browsers then refuse the cookie if another
// subdomain set it, or if it could be sent unencrypted.
func (l *Local) cookieName() string {
	if l.secure {
		return "__Host-ztg_session"
	}
	return "ztg_session"
}

func (l *Local) token(r *http.Request) Token {
	c, err := r.Cookie(l.cookieName())
	if err != nil {
		return ""
	}
	return Token(c.Value)
}

// setCookie uses SameSite=Lax, so that a link to an approval in a chat message opens signed
// in. Requests that change something are protected by CrossOriginProtection as well.
func (l *Local) setCookie(w http.ResponseWriter, token Token, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: l.cookieName(), Value: string(token), Path: "/", Expires: expires,
		Secure: l.secure, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func decode(w http.ResponseWriter, r *http.Request, into any) bool {
	if t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || t != "application/json" {
		replyError(w, http.StatusUnsupportedMediaType, "NOT_JSON", "Send JSON.")
		return false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	d.DisallowUnknownFields()
	if err := d.Decode(into); err != nil || d.More() {
		// The error may quote the body, which holds a password.
		replyError(w, http.StatusBadRequest, "BAD_REQUEST", "The request could not be read.")
		return false
	}
	return true
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body) // the client is gone if this fails
}

func replyError(w http.ResponseWriter, status int, code, message string) {
	reply(w, status, map[string]any{"error": map[string]string{"code": code, "message": message}})
}

func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}
