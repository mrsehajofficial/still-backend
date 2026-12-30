package auth

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"strings"
	"time"

	"github.com/stillapp/still/backend/internal/httputil"
)

type ctxKey struct{}

// SessionValidator verifies that the session and device tied to an access JWT are still active.
type SessionValidator interface {
	IsSessionActive(ctx context.Context, userID, deviceID, sessionID string) (bool, error)
}

func WithClaims(ctx context.Context, c Claims) context.Context {
	return context.WithValue(ctx, ctxKey{}, c)
}

func ClaimsFromContext(ctx context.Context) (Claims, bool) {
	c, ok := ctx.Value(ctxKey{}).(Claims)
	return c, ok
}

func ExtractBearerToken(r *http.Request) string {
	authz := r.Header.Get("Authorization")
	if len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
		return strings.TrimSpace(authz[7:])
	}
	return ""
}

func Middleware(pub ed25519.PublicKey, validators ...SessionValidator) func(http.Handler) http.Handler {
	var validator SessionValidator
	if len(validators) > 0 {
		validator = validators[0]
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token := ExtractBearerToken(r)
			if token == "" {
				httputil.WriteError(w, http.StatusUnauthorized, "unauthorized", "missing bearer token")
				return
			}
			claims, err := VerifyJWT(pub, token, "access", time.Now())
			if err != nil {
				code := "invalid_token"
				if err == ErrExpiredToken {
					code = "token_expired"
				}
				httputil.WriteError(w, http.StatusUnauthorized, code, err.Error())
				return
			}
			if validator != nil {
				active, vErr := validator.IsSessionActive(r.Context(), claims.Subject, claims.DeviceID, claims.SessionID)
				if vErr != nil {
					httputil.WriteError(w, http.StatusServiceUnavailable, "auth_unavailable", "unable to verify session")
					return
				}
				if !active {
					httputil.WriteError(w, http.StatusUnauthorized, "session_revoked", "session or device has been revoked")
					return
				}
			}
			next.ServeHTTP(w, r.WithContext(WithClaims(r.Context(), claims)))
		})
	}
}
