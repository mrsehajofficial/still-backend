package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/stillapp/still/backend/internal/httputil"
	"github.com/stillapp/still/backend/internal/mailer"
)

func (h *Handler) SetMailer(m mailer.Sender, publicBaseURL string) {
	h.mailer = m
	h.publicBaseURL = strings.TrimRight(publicBaseURL, "/")
}

func generateOpaqueToken() (raw string, hash []byte, err error) {
	buf := make([]byte, 32)
	if _, err = rand.Read(buf); err != nil {
		return "", nil, err
	}
	raw = hex.EncodeToString(buf)
	sum := sha256.Sum256([]byte(raw))
	return raw, sum[:], nil
}

func hashToken(raw string) []byte {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return sum[:]
}

func (h *Handler) RequestEmailVerify(w http.ResponseWriter, r *http.Request) {
	claims, ok := ClaimsFromContext(r.Context())
	if !ok {
		httputil.WriteError(w, http.StatusUnauthorized, "unauthorized", "missing auth")
		return
	}
	if !h.checkLimit(w, r, "email_verify_req", claims.Subject, 5, time.Hour) {
		return
	}
	if h.mailer == nil || !h.mailer.Enabled() {
		httputil.WriteError(w, http.StatusServiceUnavailable, "email_not_configured", "SMTP email delivery is not configured on this server yet")
		return
	}
	var email string
	var verified bool
	if err := h.pool.QueryRow(r.Context(), `SELECT email, email_verified FROM users WHERE id = $1`, claims.Subject).Scan(&email, &verified); err != nil {
		httputil.WriteError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if verified {
		httputil.WriteJSON(w, http.StatusOK, map[string]bool{"already_verified": true})
		return
	}
	if !h.checkOTPSendLimits(w, r, email) {
		return
	}
	raw, hash, err := generateOpaqueToken()
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "crypto_error", "failed to generate token")
		return
	}
	_, _ = h.pool.Exec(r.Context(), `UPDATE email_tokens SET used_at = now() WHERE user_id = $1 AND purpose = 'verify_email' AND used_at IS NULL`, claims.Subject)
	if _, err := h.pool.Exec(r.Context(), `
		INSERT INTO email_tokens (user_id, purpose, token_hash, expires_at)
		VALUES ($1, 'verify_email', $2, $3)
	`, claims.Subject, hash, time.Now().Add(24*time.Hour)); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to create verification token")
		return
	}
	if err := h.sendOTPEmail(email, "Verify your Still email", "Verify your Still email address.", raw, "This code expires in 24 hours."); err != nil {
		h.handleMailSendError(w, err)
		return
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]bool{"sent": true})
}

func (h *Handler) ConfirmEmailVerify(w http.ResponseWriter, r *http.Request) {
	if !h.checkLimit(w, r, "email_verify_confirm", httputil.ClientIP(r), 10, time.Minute) {
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if err := httputil.DecodeJSON(w, r, 4<<10, &req); err != nil || strings.TrimSpace(req.Token) == "" {
		httputil.WriteError(w, http.StatusBadRequest, "bad_token", "verification token is required")
		return
	}
	tx, err := h.pool.Begin(r.Context())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "database unavailable")
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()
	var tokenID, userID string
	var failedAttempts int
	err = tx.QueryRow(r.Context(), `
		SELECT id, user_id, failed_attempts FROM email_tokens
		WHERE token_hash = $1 AND purpose = 'verify_email' AND used_at IS NULL AND expires_at > now()
		FOR UPDATE
	`, hashToken(req.Token)).Scan(&tokenID, &userID, &failedAttempts)
	if err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_token", "verification code is invalid or expired")
		return
	}
	if failedAttempts >= otpMaxAttempts {
		_, _ = tx.Exec(r.Context(), `UPDATE email_tokens SET used_at = now() WHERE id = $1`, tokenID)
		_ = tx.Commit(r.Context())
		httputil.WriteError(w, http.StatusBadRequest, "invalid_token", "verification code expired — request a new one")
		return
	}
	_, _ = tx.Exec(r.Context(), `UPDATE email_tokens SET used_at = now() WHERE id = $1`, tokenID)
	_, _ = tx.Exec(r.Context(), `UPDATE users SET email_verified = TRUE, updated_at = now() WHERE id = $1`, userID)
	if err := tx.Commit(r.Context()); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "commit failed")
		return
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]bool{"verified": true})
}

// RequestPasswordReset sends a single-use reset code without revealing whether the email exists.
func (h *Handler) RequestPasswordReset(w http.ResponseWriter, r *http.Request) {
	if !h.checkLimit(w, r, "pw_reset_req", httputil.ClientIP(r), 5, 15*time.Minute) {
		return
	}
	if h.mailer == nil || !h.mailer.Enabled() {
		httputil.WriteError(w, http.StatusServiceUnavailable, "email_not_configured", "SMTP email delivery is not configured on this server yet")
		return
	}
	var req struct {
		Email string `json:"email"`
	}
	if err := httputil.DecodeJSON(w, r, 4<<10, &req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_json", "invalid request")
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if !emailRe.MatchString(email) {
		httputil.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	var userID string
	if err := h.pool.QueryRow(r.Context(), `SELECT id FROM users WHERE email = $1`, email).Scan(&userID); err == nil {
		if raw, hash, gErr := generateOpaqueToken(); gErr == nil {
			_, _ = h.pool.Exec(r.Context(), `UPDATE email_tokens SET used_at = now() WHERE user_id = $1 AND purpose = 'reset_password' AND used_at IS NULL`, userID)
			_, _ = h.pool.Exec(r.Context(), `
				INSERT INTO email_tokens (user_id, purpose, token_hash, expires_at)
				VALUES ($1, 'reset_password', $2, $3)
			`, userID, hash, time.Now().Add(30*time.Minute))
			body := fmt.Sprintf("Reset your Still password.\n\nReset code: %s\n\nThis code expires in 30 minutes. Resetting your password logs out all existing devices.", raw)
			_ = h.mailer.Send(email, "Reset your Still password", body)
		}
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *Handler) ConfirmPasswordReset(w http.ResponseWriter, r *http.Request) {
	if !h.checkLimit(w, r, "pw_reset_confirm", httputil.ClientIP(r), 8, 15*time.Minute) {
		return
	}
	var req struct {
		Token       string `json:"token"`
		NewPassword string `json:"new_password"`
	}
	if err := httputil.DecodeJSON(w, r, 8<<10, &req); err != nil || strings.TrimSpace(req.Token) == "" {
		httputil.WriteError(w, http.StatusBadRequest, "bad_json", "token and new_password are required")
		return
	}
	newHash, err := HashPassword(req.NewPassword)
	if err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}
	tx, err := h.pool.Begin(r.Context())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "database unavailable")
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()
	var tokenID, userID string
	err = tx.QueryRow(r.Context(), `
		SELECT id, user_id FROM email_tokens
		WHERE token_hash = $1 AND purpose = 'reset_password' AND used_at IS NULL AND expires_at > now()
		FOR UPDATE
	`, hashToken(req.Token)).Scan(&tokenID, &userID)
	if err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_token", "reset code is invalid or expired")
		return
	}
	_, _ = tx.Exec(r.Context(), `UPDATE email_tokens SET used_at = now() WHERE id = $1`, tokenID)
	_, _ = tx.Exec(r.Context(), `UPDATE users SET password_hash = $2, updated_at = now() WHERE id = $1`, userID, newHash)
	_, _ = tx.Exec(r.Context(), `UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, userID)
	_, _ = tx.Exec(r.Context(), `UPDATE devices SET revoked_at = now(), fcm_token = NULL WHERE user_id = $1 AND revoked_at IS NULL`, userID)
	if err := tx.Commit(r.Context()); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "commit failed")
		return
	}
	if h.revoker != nil {
		h.revoker.DisconnectUser(userID)
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]bool{"reset": true})
}
