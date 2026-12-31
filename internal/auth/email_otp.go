package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"html"
	"math/big"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stillapp/still/backend/internal/httputil"
	"github.com/stillapp/still/backend/internal/mailer"
)

const (
	otpTTL         = 15 * time.Minute
	otpMaxAttempts = 5
	genericOTPMsg  = "If eligible, a 6-digit verification code has been sent."
)

var disposableDomains = map[string]struct{}{
	"10minutemail.com":  {},
	"dispostable.com":   {},
	"fakeinbox.com":     {},
	"getnada.com":       {},
	"guerrillamail.com": {},
	"maildrop.cc":       {},
	"mailinator.com":    {},
	"mohmal.com":        {},
	"sharklasers.com":   {},
	"temp-mail.org":     {},
	"tempmail.com":      {},
	"throwawaymail.com": {},
	"trashmail.com":     {},
	"yopmail.com":       {},
}

func (h *Handler) SetOTPConfig(hmacSecret []byte, requireOnRegister bool) {
	if len(hmacSecret) > 0 {
		h.otpSecret = append([]byte(nil), hmacSecret...)
	}
	h.requireEmailVerify = requireOnRegister
}

func (h *Handler) shouldRequireEmailVerification() bool {
	return h.requireEmailVerify && h.mailer != nil && h.mailer.Enabled()
}

func isDisposableEmail(email string) bool {
	idx := strings.LastIndex(email, "@")
	if idx < 0 || idx == len(email)-1 {
		return true
	}
	domain := strings.ToLower(strings.TrimSpace(email[idx+1:]))
	if _, bad := disposableDomains[domain]; bad {
		return true
	}
	for d := range disposableDomains {
		if strings.HasSuffix(domain, "."+d) {
			return true
		}
	}
	return false
}

func validateEmailInput(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n,;") {
		return "", errors.New("please provide a valid email address")
	}
	email := strings.ToLower(strings.TrimSpace(raw))
	if email == "" || len(email) > 254 || !emailRe.MatchString(email) {
		return "", errors.New("please provide a valid email address")
	}
	if isDisposableEmail(email) {
		return "", errors.New("disposable email addresses are not supported")
	}
	return email, nil
}

func generateSixDigitOTP() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

func (h *Handler) computeOTPHMAC(purpose, email, code string) []byte {
	mac := hmac.New(sha256.New, h.otpSecret)
	mac.Write([]byte(purpose))
	mac.Write([]byte{':'})
	mac.Write([]byte(strings.ToLower(strings.TrimSpace(email))))
	mac.Write([]byte{':'})
	mac.Write([]byte(strings.TrimSpace(code)))
	return mac.Sum(nil)
}

func clientSubnet(ipStr string) string {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return strings.TrimSpace(ipStr)
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.Mask(net.CIDRMask(24, 32)).String() + "/24"
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// checkOTPSendLimits enforces MailCore Layer 2 multi-key limits:
// 1/60s per email, 3/hour per email, 5/hour per IP, 10/day per /24 IPv4 (or /64 IPv6).
func (h *Handler) checkOTPSendLimits(w http.ResponseWriter, r *http.Request, email string) bool {
	ip := httputil.ClientIP(r)
	subnet := clientSubnet(ip)
	if !h.checkLimit(w, r, "otp_email_cd", email, 1, time.Minute) {
		return false
	}
	if !h.checkLimit(w, r, "otp_email_hr", email, 3, time.Hour) {
		return false
	}
	if !h.checkLimit(w, r, "otp_ip_hr", ip, 5, time.Hour) {
		return false
	}
	if !h.checkLimit(w, r, "otp_subnet_day", subnet, 10, 24*time.Hour) {
		return false
	}
	return true
}

func (h *Handler) sendOTPEmail(to, subject, headline, code, note string) error {
	text := fmt.Sprintf("%s\n\nVerification code: %s\n\n%s\n\nIf you did not request this, you can safely ignore this email.", headline, code, note)
	safeHeadline := html.EscapeString(headline)
	safeCode := html.EscapeString(code)
	safeNote := html.EscapeString(note)
	htmlBody := fmt.Sprintf(`<!doctype html><html><body style="margin:0;padding:24px;background:#0b0b0c;color:#edeae2;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;">
<div style="max-width:440px;margin:0 auto;background:#141416;border:1px solid #2a2a2e;border-radius:18px;padding:28px;">
  <div style="font-size:12px;letter-spacing:0.14em;color:#a09d99;font-weight:700;margin-bottom:14px;">STILL &middot; VERIFICATION</div>
  <h1 style="margin:0 0 12px;font-size:20px;font-weight:600;color:#edeae2;">%s</h1>
  <div style="margin:18px 0;padding:16px;text-align:center;background:#0b0b0c;border:1px solid #303036;border-radius:12px;font-size:30px;font-weight:700;letter-spacing:0.28em;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:#edeae2;">%s</div>
  <p style="margin:0 0 10px;font-size:13px;line-height:1.5;color:#a09d99;">%s</p>
  <p style="margin:0;font-size:12px;color:#6e6c69;">If you did not request this code, you can safely ignore this email.</p>
</div></body></html>`, safeHeadline, safeCode, safeNote)
	if rich, ok := h.mailer.(mailer.RichSender); ok {
		return rich.SendRich(to, subject, text, htmlBody)
	}
	return h.mailer.Send(to, subject, text)
}

func (h *Handler) handleMailSendError(w http.ResponseWriter, err error) {
	var rl *mailer.MailRateLimitError
	if errors.As(err, &rl) {
		sec := int(rl.RetryAfter.Seconds())
		if sec < 1 {
			sec = 60
		}
		w.Header().Set("Retry-After", fmt.Sprintf("%d", sec))
		httputil.WriteError(w, http.StatusTooManyRequests, "mail_rate_limited", fmt.Sprintf("email delivery is busy, please retry in %ds", sec))
		return
	}
	httputil.WriteError(w, http.StatusBadGateway, "mail_error", "failed to send verification email")
}

// VerifyRegistration confirms the 6-digit OTP and atomically creates the verified account + session.
func (h *Handler) VerifyRegistration(w http.ResponseWriter, r *http.Request) {
	if !h.checkLimit(w, r, "reg_verify_ip", httputil.ClientIP(r), 10, time.Minute) {
		return
	}
	var req struct {
		Email      string `json:"email"`
		Code       string `json:"code"`
		DeviceName string `json:"device_name"`
		Platform   string `json:"platform"`
	}
	if err := httputil.DecodeJSON(w, r, 4<<10, &req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_json", "invalid request body")
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	code := strings.TrimSpace(req.Code)
	deviceName := strings.TrimSpace(req.DeviceName)
	if deviceName == "" {
		deviceName = "Android Device"
	}
	if email == "" || len(code) != 6 {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_code", "please enter the 6-digit verification code")
		return
	}

	tx, err := h.pool.Begin(r.Context())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "database unavailable")
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()

	var username, displayName, pwHash string
	var otpHash []byte
	var expiresAt time.Time
	var failedAttempts int
	err = tx.QueryRow(r.Context(), `
		SELECT username, display_name, password_hash, otp_hash, expires_at, failed_attempts
		FROM pending_registrations
		WHERE email = $1
		FOR UPDATE
	`, email).Scan(&username, &displayName, &pwHash, &otpHash, &expiresAt, &failedAttempts)
	if err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_code", "verification code is invalid or expired")
		return
	}
	if time.Now().After(expiresAt) || failedAttempts >= otpMaxAttempts {
		_, _ = tx.Exec(r.Context(), `DELETE FROM pending_registrations WHERE email = $1`, email)
		_ = tx.Commit(r.Context())
		httputil.WriteError(w, http.StatusBadRequest, "invalid_code", "verification code expired — please register again")
		return
	}

	expected := h.computeOTPHMAC("register_verify", email, code)
	if !hmac.Equal(otpHash, expected) {
		nextAttempts := failedAttempts + 1
		if nextAttempts >= otpMaxAttempts {
			_, _ = tx.Exec(r.Context(), `DELETE FROM pending_registrations WHERE email = $1`, email)
		} else {
			_, _ = tx.Exec(r.Context(), `UPDATE pending_registrations SET failed_attempts = $2, updated_at = now() WHERE email = $1`, email, nextAttempts)
		}
		_ = tx.Commit(r.Context())
		if nextAttempts >= otpMaxAttempts {
			httputil.WriteError(w, http.StatusBadRequest, "invalid_code", "too many wrong attempts — please request a new code")
			return
		}
		httputil.WriteError(w, http.StatusBadRequest, "invalid_code", "incorrect verification code")
		return
	}

	var user UserDTO
	var reelsFree time.Time
	err = tx.QueryRow(r.Context(), `
		INSERT INTO users (email, email_verified, username, display_name, password_hash)
		VALUES ($1, TRUE, $2, $3, $4)
		RETURNING id, email, username, display_name, bio, COALESCE(avatar_key, ''), status_text,
		          totp_enabled, is_private, show_read_rcpts, show_typing, show_last_seen, reels_free_since
	`, email, username, displayName, pwHash).Scan(
		&user.ID, &user.Email, &user.Username, &user.DisplayName, &user.Bio, &user.AvatarKey, &user.StatusText,
		&user.TOTPEnabled, &user.IsPrivate, &user.ShowReadRcpts, &user.ShowTyping, &user.ShowLastSeen, &reelsFree,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			_, _ = tx.Exec(r.Context(), `DELETE FROM pending_registrations WHERE email = $1`, email)
			_ = tx.Commit(r.Context())
			httputil.WriteError(w, http.StatusConflict, "account_exists", "email or username is already taken")
			return
		}
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to create account")
		return
	}
	user.ReelsFreeSince = reelsFree.UnixMilli()

	resp, err := h.issueSessionTx(r.Context(), tx, user.ID, deviceName, normalizePlatform(req.Platform), r.UserAgent())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "session_error", "failed to create session")
		return
	}
	_, _ = tx.Exec(r.Context(), `DELETE FROM pending_registrations WHERE email = $1`, email)
	if err := tx.Commit(r.Context()); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "commit failed")
		return
	}
	resp.User = &user
	httputil.WriteJSON(w, http.StatusCreated, resp)
}

// ResendRegistrationOTP rotates and resends a pending signup code with anti-enumeration.
func (h *Handler) ResendRegistrationOTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
	}
	if err := httputil.DecodeJSON(w, r, 4<<10, &req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_json", "invalid request body")
		return
	}
	email, err := validateEmailInput(req.Email)
	if err != nil {
		httputil.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "message": genericOTPMsg})
		return
	}
	if !h.checkOTPSendLimits(w, r, email) {
		return
	}
	if !h.shouldRequireEmailVerification() {
		httputil.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "message": genericOTPMsg})
		return
	}
	code, gErr := generateSixDigitOTP()
	if gErr != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "crypto_error", "failed to generate code")
		return
	}
	hash := h.computeOTPHMAC("register_verify", email, code)
	tag, uErr := h.pool.Exec(r.Context(), `
		UPDATE pending_registrations
		SET otp_hash = $2, expires_at = $3, failed_attempts = 0, updated_at = now()
		WHERE email = $1
	`, email, hash, time.Now().Add(otpTTL))
	if uErr == nil && tag.RowsAffected() > 0 {
		if mErr := h.sendOTPEmail(email, "Your Still verification code", "Confirm your email to finish creating your Still account.", code, "This code expires in 15 minutes."); mErr != nil {
			h.handleMailSendError(w, mErr)
			return
		}
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "message": genericOTPMsg})
}
