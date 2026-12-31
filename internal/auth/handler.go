package auth

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stillapp/still/backend/internal/httputil"
	"github.com/stillapp/still/backend/internal/mailer"
	"github.com/stillapp/still/backend/internal/observability"
	"github.com/stillapp/still/backend/internal/ratelimit"
)

var usernameRe = regexp.MustCompile(`^[a-z0-9._]{3,30}$`)
var emailRe = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)

type Handler struct {
	pool            *pgxpool.Pool
	jwtPriv         ed25519.PrivateKey
	jwtPub          ed25519.PublicKey
	totpEncKey      []byte
	accessTTL       time.Duration
	refreshTTL      time.Duration
	limiter         *ratelimit.Limiter
	metrics         *observability.Metrics
	revoker         SessionRevoker
	mailer             mailer.Sender
	publicBaseURL      string
	otpSecret          []byte
	requireEmailVerify bool
}

func (h *Handler) SetRevoker(r SessionRevoker) {
	h.revoker = r
}

func (h *Handler) SetPublicBaseURL(baseURL string) {
	h.publicBaseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
}

func NewHandler(
	pool *pgxpool.Pool,
	jwtPriv ed25519.PrivateKey,
	jwtPub ed25519.PublicKey,
	totpEncKey []byte,
	accessTTL, refreshTTL time.Duration,
	limiter *ratelimit.Limiter,
	metrics *observability.Metrics,
) *Handler {
	return &Handler{
		pool:       pool,
		jwtPriv:    jwtPriv,
		jwtPub:     jwtPub,
		totpEncKey: totpEncKey,
		accessTTL:  accessTTL,
		refreshTTL: refreshTTL,
		limiter:    limiter,
		metrics:    metrics,
	}
}

type registerReq struct {
	Email       string `json:"email"`
	Password    string `json:"password"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	DeviceName  string `json:"device_name"`
	Platform    string `json:"platform"`
	Website     string `json:"website"` // Honeypot field (must stay empty)
}

type loginReq struct {
	Identifier string `json:"identifier"` // email or @username
	Password   string `json:"password"`
	DeviceName string `json:"device_name"`
	Platform   string `json:"platform"`
}

type totpVerifyReq struct {
	ChallengeToken string `json:"challenge_token"`
	Code           string `json:"code"`
	DeviceName     string `json:"device_name"`
	Platform       string `json:"platform"`
}

type refreshReq struct {
	RefreshToken string `json:"refresh_token"`
}

type authResp struct {
	AccessToken        string   `json:"access_token,omitempty"`
	RefreshToken       string   `json:"refresh_token,omitempty"`
	ExpiresIn          int64    `json:"expires_in,omitempty"`
	SessionExpiresAtMs int64    `json:"session_expires_at_ms,omitempty"`
	User               *UserDTO `json:"user,omitempty"`
	DeviceID           string   `json:"device_id,omitempty"`
	SessionID          string   `json:"session_id,omitempty"`
	TOTPRequired       bool     `json:"totp_required,omitempty"`
	Challenge          string   `json:"challenge_token,omitempty"`
}

type UserDTO struct {
	ID             string `json:"id"`
	Email          string `json:"email,omitempty"`
	Username       string `json:"username"`
	DisplayName    string `json:"display_name"`
	Bio            string `json:"bio"`
	AvatarKey      string `json:"avatar_key,omitempty"`
	StatusText     string `json:"status_text"`
	TOTPEnabled    bool   `json:"totp_enabled"`
	IsPrivate      bool   `json:"is_private"`
	ShowReadRcpts  bool   `json:"show_read_rcpts"`
	ShowTyping     bool   `json:"show_typing"`
	ShowLastSeen   bool   `json:"show_last_seen"`
	ReelsFreeSince int64  `json:"reels_free_since_ms"`
}

func (h *Handler) checkLimit(w http.ResponseWriter, r *http.Request, bucket, subject string, limit int, window time.Duration) bool {
	if h.limiter == nil {
		return true
	}
	ok, err := h.limiter.Allow(r.Context(), bucket, subject, limit, window)
	if err != nil {
		httputil.WriteError(w, http.StatusServiceUnavailable, "rate_limit_unavailable", "temporary server error")
		return false
	}
	if !ok {
		if h.metrics != nil {
			h.metrics.RateLimitDenied.WithLabelValues(bucket).Inc()
		}
		httputil.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts, please slow down")
		return false
	}
	return true
}

func normalizePlatform(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "desktop_android":
		return "desktop_android"
	case "web":
		return "web"
	default:
		return "android"
	}
}

func (h *Handler) Register(w http.ResponseWriter, r *http.Request) {
	if !h.checkLimit(w, r, "register", httputil.ClientIP(r), 10, time.Minute) {
		return
	}
	var req registerReq
	if err := httputil.DecodeJSON(w, r, 16<<10, &req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_json", "invalid request body")
		return
	}
	if strings.TrimSpace(req.Website) != "" {
		// Silently drop honeypot-triggered bot submissions.
		httputil.WriteJSON(w, http.StatusAccepted, map[string]any{
			"verification_required": true,
			"email":                 strings.ToLower(strings.TrimSpace(req.Email)),
			"message":               genericOTPMsg,
		})
		return
	}
	email, eErr := validateEmailInput(req.Email)
	username := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(req.Username), "@"))
	displayName := strings.TrimSpace(req.DisplayName)
	deviceName := strings.TrimSpace(req.DeviceName)
	if deviceName == "" {
		deviceName = "Android Device"
	}
	if eErr != nil {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_email", eErr.Error())
		return
	}
	if !usernameRe.MatchString(username) {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_username", "username must be 3-30 lowercase letters, digits, dots, or underscores")
		return
	}
	if displayName == "" || len(displayName) > 64 {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_display_name", "display name must be 1-64 characters")
		return
	}
	pwHash, err := HashPassword(req.Password)
	if err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}

	if h.shouldRequireEmailVerification() {
		if !h.checkOTPSendLimits(w, r, email) {
			return
		}
		var usernameTaken bool
		_ = h.pool.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM users WHERE username = $1)`, username).Scan(&usernameTaken)
		if usernameTaken {
			httputil.WriteError(w, http.StatusConflict, "username_taken", "that username is already taken")
			return
		}
		var emailExists bool
		_ = h.pool.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM users WHERE email = $1)`, email).Scan(&emailExists)
		if emailExists {
			// Anti-enumeration: match normal response without overwriting or emailing the existing account.
			httputil.WriteJSON(w, http.StatusAccepted, map[string]any{
				"verification_required": true,
				"email":                 email,
				"message":               genericOTPMsg,
			})
			return
		}
		code, gErr := generateSixDigitOTP()
		if gErr != nil {
			httputil.WriteError(w, http.StatusInternalServerError, "crypto_error", "failed to generate verification code")
			return
		}
		otpHash := h.computeOTPHMAC("register_verify", email, code)
		if _, err := h.pool.Exec(r.Context(), `
			INSERT INTO pending_registrations (email, username, display_name, password_hash, otp_hash, expires_at, failed_attempts)
			VALUES ($1, $2, $3, $4, $5, $6, 0)
			ON CONFLICT (email) DO UPDATE SET
				username = EXCLUDED.username,
				display_name = EXCLUDED.display_name,
				password_hash = EXCLUDED.password_hash,
				otp_hash = EXCLUDED.otp_hash,
				expires_at = EXCLUDED.expires_at,
				failed_attempts = 0,
				updated_at = now()
		`, email, username, displayName, pwHash, otpHash, time.Now().Add(otpTTL)); err != nil {
			httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to stage registration")
			return
		}
		if mErr := h.sendOTPEmail(email, "Your Still verification code", "Confirm your email to finish creating your Still account.", code, "This code expires in 15 minutes."); mErr != nil {
			_, _ = h.pool.Exec(r.Context(), `DELETE FROM pending_registrations WHERE email = $1`, email)
			h.handleMailSendError(w, mErr)
			return
		}
		httputil.WriteJSON(w, http.StatusAccepted, map[string]any{
			"verification_required": true,
			"email":                 email,
			"message":               genericOTPMsg,
		})
		return
	}

	tx, err := h.pool.Begin(r.Context())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "database unavailable")
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()

	var user UserDTO
	var reelsFree time.Time
	err = tx.QueryRow(r.Context(), `
		INSERT INTO users (email, username, display_name, password_hash)
		VALUES ($1, $2, $3, $4)
		RETURNING id, email, username, display_name, bio, COALESCE(avatar_key, ''), status_text,
		          totp_enabled, is_private, show_read_rcpts, show_typing, show_last_seen, reels_free_since
	`, email, username, displayName, pwHash).Scan(
		&user.ID, &user.Email, &user.Username, &user.DisplayName, &user.Bio, &user.AvatarKey, &user.StatusText,
		&user.TOTPEnabled, &user.IsPrivate, &user.ShowReadRcpts, &user.ShowTyping, &user.ShowLastSeen, &reelsFree,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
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
	if err := tx.Commit(r.Context()); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "commit failed")
		return
	}
	resp.User = &user
	httputil.WriteJSON(w, http.StatusCreated, resp)
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	if !h.checkLimit(w, r, "login", httputil.ClientIP(r), 10, time.Minute) {
		return
	}
	var req loginReq
	if err := httputil.DecodeJSON(w, r, 16<<10, &req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_json", "invalid request body")
		return
	}
	ident := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(req.Identifier), "@"))
	if ident == "" || req.Password == "" {
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_credentials", "invalid email/username or password")
		return
	}

	var user UserDTO
	var pwHash string
	var reelsFree time.Time
	err := h.pool.QueryRow(r.Context(), `
		SELECT id, email, username, display_name, bio, COALESCE(avatar_key, ''), status_text,
		       password_hash, totp_enabled, is_private, show_read_rcpts, show_typing, show_last_seen, reels_free_since
		FROM users
		WHERE email = $1 OR username = $1
	`, ident).Scan(
		&user.ID, &user.Email, &user.Username, &user.DisplayName, &user.Bio, &user.AvatarKey, &user.StatusText,
		&pwHash, &user.TOTPEnabled, &user.IsPrivate, &user.ShowReadRcpts, &user.ShowTyping, &user.ShowLastSeen, &reelsFree,
	)
	if err != nil {
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_credentials", "invalid email/username or password")
		return
	}
	ok, err := VerifyPassword(req.Password, pwHash)
	if err != nil || !ok {
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_credentials", "invalid email/username or password")
		return
	}
	user.ReelsFreeSince = reelsFree.UnixMilli()

	if user.TOTPEnabled {
		challenge, err := SignJWT(h.jwtPriv, Claims{
			Subject: user.ID,
			Kind:    "totp_challenge",
		}, 5*time.Minute, time.Now())
		if err != nil {
			httputil.WriteError(w, http.StatusInternalServerError, "token_error", "failed to issue challenge")
			return
		}
		httputil.WriteJSON(w, http.StatusOK, authResp{
			TOTPRequired: true,
			Challenge:    challenge,
		})
		return
	}

	deviceName := strings.TrimSpace(req.DeviceName)
	if deviceName == "" {
		deviceName = "Android Device"
	}
	tx, err := h.pool.Begin(r.Context())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "database unavailable")
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()
	resp, err := h.issueSessionTx(r.Context(), tx, user.ID, deviceName, normalizePlatform(req.Platform), r.UserAgent())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "session_error", "failed to issue session")
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "commit failed")
		return
	}
	resp.User = &user
	httputil.WriteJSON(w, http.StatusOK, resp)
}

func (h *Handler) VerifyTOTPChallenge(w http.ResponseWriter, r *http.Request) {
	if !h.checkLimit(w, r, "totp", httputil.ClientIP(r), 8, time.Minute) {
		return
	}
	var req totpVerifyReq
	if err := httputil.DecodeJSON(w, r, 16<<10, &req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_json", "invalid request body")
		return
	}
	claims, err := VerifyJWT(h.jwtPub, req.ChallengeToken, "totp_challenge", time.Now())
	if err != nil {
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_challenge", "2FA challenge expired or invalid")
		return
	}

	var user UserDTO
	var totpEnc []byte
	var reelsFree time.Time
	err = h.pool.QueryRow(r.Context(), `
		SELECT id, email, username, display_name, bio, COALESCE(avatar_key, ''), status_text,
		       totp_enabled, totp_secret_enc, is_private, show_read_rcpts, show_typing, show_last_seen, reels_free_since
		FROM users WHERE id = $1
	`, claims.Subject).Scan(
		&user.ID, &user.Email, &user.Username, &user.DisplayName, &user.Bio, &user.AvatarKey, &user.StatusText,
		&user.TOTPEnabled, &totpEnc, &user.IsPrivate, &user.ShowReadRcpts, &user.ShowTyping, &user.ShowLastSeen, &reelsFree,
	)
	if err != nil || !user.TOTPEnabled || len(totpEnc) == 0 {
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_challenge", "2FA not active for user")
		return
	}
	user.ReelsFreeSince = reelsFree.UnixMilli()

	secret, err := DecryptSecret(h.totpEncKey, totpEnc)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "totp_error", "unable to decrypt 2FA secret")
		return
	}

	verified := VerifyTOTP(secret, req.Code, time.Now())
	if !verified {
		verified = h.consumeRecoveryCode(r.Context(), user.ID, req.Code)
	}
	if !verified {
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_totp", "invalid authenticator or recovery code")
		return
	}

	deviceName := strings.TrimSpace(req.DeviceName)
	if deviceName == "" {
		deviceName = "Android Device"
	}
	tx, err := h.pool.Begin(r.Context())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "database unavailable")
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()
	resp, err := h.issueSessionTx(r.Context(), tx, user.ID, deviceName, normalizePlatform(req.Platform), r.UserAgent())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "session_error", "failed to create session")
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "commit failed")
		return
	}
	resp.User = &user
	httputil.WriteJSON(w, http.StatusOK, resp)
}

func (h *Handler) consumeRecoveryCode(ctx context.Context, userID, input string) bool {
	trimmed := strings.ToUpper(strings.TrimSpace(input))
	if len(trimmed) < 8 {
		return false
	}
	rows, err := h.pool.Query(ctx, `
		SELECT id, code_hash FROM totp_recovery_codes
		WHERE user_id = $1 AND used_at IS NULL
	`, userID)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var hash string
		if err := rows.Scan(&id, &hash); err != nil {
			continue
		}
		if ok, err := VerifyPassword(trimmed, hash); err == nil && ok {
			tag, err := h.pool.Exec(ctx, `UPDATE totp_recovery_codes SET used_at = now() WHERE id = $1 AND used_at IS NULL`, id)
			return err == nil && tag.RowsAffected() == 1
		}
	}
	return false
}

// Refresh rotates the opaque refresh token; reusing an already-used token revokes the entire session family.
func (h *Handler) Refresh(w http.ResponseWriter, r *http.Request) {
	if !h.checkLimit(w, r, "refresh", httputil.ClientIP(r), 30, time.Minute) {
		return
	}
	var req refreshReq
	if err := httputil.DecodeJSON(w, r, 8<<10, &req); err != nil || req.RefreshToken == "" {
		httputil.WriteError(w, http.StatusBadRequest, "bad_json", "refresh_token is required")
		return
	}
	hash := HashRefreshToken(req.RefreshToken)

	tx, err := h.pool.Begin(r.Context())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "database unavailable")
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()

	var sessID, userID, deviceID, familyID, platform string
	var expiresAt time.Time
	var usedAt, revokedAt, deviceRevokedAt, hardExpiresAt *time.Time
	err = tx.QueryRow(r.Context(), `
		SELECT s.id, s.user_id, s.device_id, s.family_id, s.expires_at, s.used_at, s.revoked_at, s.hard_expires_at, d.revoked_at, d.platform
		FROM sessions s
		JOIN devices d ON d.id = s.device_id
		WHERE s.refresh_hash = $1 FOR UPDATE OF s
	`, hash).Scan(&sessID, &userID, &deviceID, &familyID, &expiresAt, &usedAt, &revokedAt, &hardExpiresAt, &deviceRevokedAt, &platform)
	if err != nil {
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_refresh", "invalid refresh token")
		return
	}
	if deviceRevokedAt != nil {
		_, _ = tx.Exec(r.Context(), `UPDATE sessions SET revoked_at = now() WHERE device_id = $1 AND revoked_at IS NULL`, deviceID)
		_ = tx.Commit(r.Context())
		httputil.WriteError(w, http.StatusUnauthorized, "device_revoked", "device has been revoked")
		return
	}
	if usedAt != nil || revokedAt != nil {
		// Reuse detected! Revoke entire token family immediately.
		_, _ = tx.Exec(r.Context(), `UPDATE sessions SET revoked_at = now() WHERE family_id = $1 AND revoked_at IS NULL`, familyID)
		_ = tx.Commit(r.Context())
		httputil.WriteError(w, http.StatusUnauthorized, "refresh_reused", "session revoked due to token reuse")
		return
	}
	now := time.Now()
	if now.After(expiresAt) || (hardExpiresAt != nil && now.After(*hardExpiresAt)) {
		httputil.WriteError(w, http.StatusUnauthorized, "session_expired", "session expired — please log in again")
		return
	}

	if _, err := tx.Exec(r.Context(), `UPDATE sessions SET used_at = now() WHERE id = $1`, sessID); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "rotation failed")
		return
	}

	newRaw, newHash, err := GenerateRefreshToken()
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "crypto_error", "token generation failed")
		return
	}
	nextRefreshExp, nextAccessTTL, ok := capSessionTTLs(now, h.refreshTTL, h.accessTTL, hardExpiresAt, platform)
	if !ok {
		httputil.WriteError(w, http.StatusUnauthorized, "session_expired", "session expired — please log in again")
		return
	}
	newSessID := uuid.NewString()
	_, err = tx.Exec(r.Context(), `
		INSERT INTO sessions (id, user_id, device_id, family_id, refresh_hash, expires_at, hard_expires_at, user_agent)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`, newSessID, userID, deviceID, familyID, newHash, nextRefreshExp, hardExpiresAt, r.UserAgent())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to store rotated token")
		return
	}
	_, _ = tx.Exec(r.Context(), `UPDATE devices SET last_active_at = now() WHERE id = $1`, deviceID)

	access, err := SignJWT(h.jwtPriv, Claims{
		Subject:   userID,
		DeviceID:  deviceID,
		SessionID: newSessID,
		Kind:      "access",
	}, nextAccessTTL, now)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "token_error", "access signing failed")
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "commit failed")
		return
	}
	var sessionExpMs int64
	if hardExpiresAt != nil {
		sessionExpMs = hardExpiresAt.UnixMilli()
	}
	httputil.WriteJSON(w, http.StatusOK, authResp{
		AccessToken:        access,
		RefreshToken:       newRaw,
		ExpiresIn:          int64(nextAccessTTL.Seconds()),
		SessionExpiresAtMs: sessionExpMs,
		DeviceID:           deviceID,
		SessionID:          newSessID,
	})
}

func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	claims, ok := ClaimsFromContext(r.Context())
	if !ok {
		httputil.WriteError(w, http.StatusUnauthorized, "unauthorized", "missing auth")
		return
	}
	_, _ = h.pool.Exec(r.Context(), `
		UPDATE sessions SET revoked_at = now() WHERE device_id = $1 AND user_id = $2 AND revoked_at IS NULL
	`, claims.DeviceID, claims.Subject)
	_, _ = h.pool.Exec(r.Context(), `
		UPDATE devices SET revoked_at = now(), fcm_token = NULL WHERE id = $1 AND user_id = $2
	`, claims.DeviceID, claims.Subject)
	if h.revoker != nil {
		h.revoker.DisconnectDevice(claims.Subject, claims.DeviceID)
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *Handler) LogoutAll(w http.ResponseWriter, r *http.Request) {
	claims, ok := ClaimsFromContext(r.Context())
	if !ok {
		httputil.WriteError(w, http.StatusUnauthorized, "unauthorized", "missing auth")
		return
	}
	_, _ = h.pool.Exec(r.Context(), `UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, claims.Subject)
	_, _ = h.pool.Exec(r.Context(), `UPDATE devices SET revoked_at = now(), fcm_token = NULL WHERE user_id = $1 AND revoked_at IS NULL`, claims.Subject)
	if h.revoker != nil {
		h.revoker.DisconnectUser(claims.Subject)
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *Handler) ListSessions(w http.ResponseWriter, r *http.Request) {
	claims, ok := ClaimsFromContext(r.Context())
	if !ok {
		httputil.WriteError(w, http.StatusUnauthorized, "unauthorized", "missing auth")
		return
	}
	rows, err := h.pool.Query(r.Context(), `
		SELECT d.id, d.device_name, d.platform, d.last_active_at, d.created_at,
		       (SELECT MAX(s.hard_expires_at) FROM sessions s WHERE s.device_id = d.id AND s.revoked_at IS NULL)
		FROM devices d
		WHERE d.user_id = $1 AND d.revoked_at IS NULL
		ORDER BY d.last_active_at DESC
	`, claims.Subject)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to load sessions")
		return
	}
	defer rows.Close()

	type sessionItem struct {
		DeviceID     string `json:"device_id"`
		DeviceName   string `json:"device_name"`
		Platform     string `json:"platform"`
		LastActiveMs int64  `json:"last_active_ms"`
		CreatedMs    int64  `json:"created_ms"`
		ExpiresAtMs  int64  `json:"expires_at_ms,omitempty"`
		Current      bool   `json:"current"`
	}
	items := make([]sessionItem, 0)
	for rows.Next() {
		var s sessionItem
		var lastActive, created time.Time
		var hardExp *time.Time
		if err := rows.Scan(&s.DeviceID, &s.DeviceName, &s.Platform, &lastActive, &created, &hardExp); err != nil {
			continue
		}
		if hardExp != nil && time.Now().After(*hardExp) {
			continue
		}
		s.LastActiveMs = lastActive.UnixMilli()
		s.CreatedMs = created.UnixMilli()
		if hardExp != nil {
			s.ExpiresAtMs = hardExp.UnixMilli()
		}
		s.Current = s.DeviceID == claims.DeviceID
		items = append(items, s)
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]any{"sessions": items})
}

func (h *Handler) RevokeSession(w http.ResponseWriter, r *http.Request) {
	claims, ok := ClaimsFromContext(r.Context())
	if !ok {
		httputil.WriteError(w, http.StatusUnauthorized, "unauthorized", "missing auth")
		return
	}
	targetID := chi.URLParam(r, "deviceId")
	if _, err := uuid.Parse(targetID); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_id", "invalid device id")
		return
	}
	_, _ = h.pool.Exec(r.Context(), `UPDATE sessions SET revoked_at = now() WHERE device_id = $1 AND user_id = $2`, targetID, claims.Subject)
	_, _ = h.pool.Exec(r.Context(), `UPDATE devices SET revoked_at = now(), fcm_token = NULL WHERE id = $1 AND user_id = $2`, targetID, claims.Subject)
	if h.revoker != nil {
		h.revoker.DisconnectDevice(claims.Subject, targetID)
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *Handler) SetupTOTP(w http.ResponseWriter, r *http.Request) {
	claims, ok := ClaimsFromContext(r.Context())
	if !ok {
		httputil.WriteError(w, http.StatusUnauthorized, "unauthorized", "missing auth")
		return
	}
	var username string
	if err := h.pool.QueryRow(r.Context(), `SELECT username FROM users WHERE id = $1`, claims.Subject).Scan(&username); err != nil {
		httputil.WriteError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	secret, err := GenerateTOTPSecret()
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "crypto_error", "failed to generate secret")
		return
	}
	sealed, err := EncryptSecret(h.totpEncKey, secret)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "crypto_error", "failed to encrypt secret")
		return
	}
	_, err = h.pool.Exec(r.Context(), `UPDATE users SET totp_secret_enc = $2, updated_at = now() WHERE id = $1 AND totp_enabled = FALSE`, claims.Subject, sealed)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to stage 2FA")
		return
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]string{
		"secret":      secret,
		"otpauth_uri": BuildOTPAuthURI("Still", username, secret),
	})
}

func (h *Handler) EnableTOTP(w http.ResponseWriter, r *http.Request) {
	claims, ok := ClaimsFromContext(r.Context())
	if !ok {
		httputil.WriteError(w, http.StatusUnauthorized, "unauthorized", "missing auth")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := httputil.DecodeJSON(w, r, 4<<10, &req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_json", "invalid request")
		return
	}
	var enc []byte
	err := h.pool.QueryRow(r.Context(), `SELECT totp_secret_enc FROM users WHERE id = $1`, claims.Subject).Scan(&enc)
	if err != nil || len(enc) == 0 {
		httputil.WriteError(w, http.StatusBadRequest, "totp_not_staged", "call /totp/setup first")
		return
	}
	secret, err := DecryptSecret(h.totpEncKey, enc)
	if err != nil || !VerifyTOTP(secret, req.Code, time.Now()) {
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_totp", "code does not match")
		return
	}
	recoveryCodes, err := GenerateRecoveryCodes(8)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "crypto_error", "failed to create recovery codes")
		return
	}

	tx, err := h.pool.Begin(r.Context())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "database unavailable")
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()
	_, _ = tx.Exec(r.Context(), `DELETE FROM totp_recovery_codes WHERE user_id = $1`, claims.Subject)
	for _, code := range recoveryCodes {
		hashed, err := HashCode(code)
		if err != nil {
			httputil.WriteError(w, http.StatusInternalServerError, "crypto_error", "hash error")
			return
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO totp_recovery_codes (user_id, code_hash) VALUES ($1, $2)`, claims.Subject, hashed); err != nil {
			httputil.WriteError(w, http.StatusInternalServerError, "db_error", "insert recovery code failed")
			return
		}
	}
	if _, err := tx.Exec(r.Context(), `UPDATE users SET totp_enabled = TRUE, updated_at = now() WHERE id = $1`, claims.Subject); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "enable failed")
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "commit failed")
		return
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"totp_enabled":   true,
		"recovery_codes": recoveryCodes,
	})
}

func (h *Handler) DisableTOTP(w http.ResponseWriter, r *http.Request) {
	claims, ok := ClaimsFromContext(r.Context())
	if !ok {
		httputil.WriteError(w, http.StatusUnauthorized, "unauthorized", "missing auth")
		return
	}
	if !h.checkLimit(w, r, "totp_disable", claims.Subject, 5, time.Minute) {
		return
	}
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := httputil.DecodeJSON(w, r, 4<<10, &req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_json", "invalid request")
		return
	}
	var pwHash string
	var enc []byte
	err := h.pool.QueryRow(r.Context(), `SELECT password_hash, totp_secret_enc FROM users WHERE id = $1`, claims.Subject).Scan(&pwHash, &enc)
	if err != nil {
		httputil.WriteError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if ok, err := VerifyPassword(req.Password, pwHash); err != nil || !ok {
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_password", "password is incorrect")
		return
	}
	secret, _ := DecryptSecret(h.totpEncKey, enc)
	if !VerifyTOTP(secret, req.Code, time.Now()) {
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_totp", "invalid authenticator code")
		return
	}
	_, _ = h.pool.Exec(r.Context(), `UPDATE users SET totp_enabled = FALSE, totp_secret_enc = NULL, updated_at = now() WHERE id = $1`, claims.Subject)
	_, _ = h.pool.Exec(r.Context(), `DELETE FROM totp_recovery_codes WHERE user_id = $1`, claims.Subject)
	httputil.WriteJSON(w, http.StatusOK, map[string]bool{"totp_enabled": false})
}

func (h *Handler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	claims, ok := ClaimsFromContext(r.Context())
	if !ok {
		httputil.WriteError(w, http.StatusUnauthorized, "unauthorized", "missing auth")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := httputil.DecodeJSON(w, r, 8<<10, &req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_json", "invalid request")
		return
	}
	var pwHash string
	if err := h.pool.QueryRow(r.Context(), `SELECT password_hash FROM users WHERE id = $1`, claims.Subject).Scan(&pwHash); err != nil {
		httputil.WriteError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if matched, err := VerifyPassword(req.CurrentPassword, pwHash); err != nil || !matched {
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_password", "current password is incorrect")
		return
	}
	newHash, err := HashPassword(req.NewPassword)
	if err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}
	_, err = h.pool.Exec(r.Context(), `UPDATE users SET password_hash = $2, updated_at = now() WHERE id = $1`, claims.Subject, newHash)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to update password")
		return
	}
	// Revoke all other device sessions & push tokens immediately on password change.
	_, _ = h.pool.Exec(r.Context(), `UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND device_id <> $2 AND revoked_at IS NULL`, claims.Subject, claims.DeviceID)
	_, _ = h.pool.Exec(r.Context(), `UPDATE devices SET revoked_at = now(), fcm_token = NULL WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL`, claims.Subject, claims.DeviceID)
	if h.revoker != nil {
		h.revoker.DisconnectOtherDevices(claims.Subject, claims.DeviceID)
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *Handler) RegisterFCMToken(w http.ResponseWriter, r *http.Request) {
	claims, ok := ClaimsFromContext(r.Context())
	if !ok {
		httputil.WriteError(w, http.StatusUnauthorized, "unauthorized", "missing auth")
		return
	}
	var req struct {
		FCMToken string `json:"fcm_token"`
	}
	if err := httputil.DecodeJSON(w, r, 4<<10, &req); err != nil || len(req.FCMToken) > 4096 {
		httputil.WriteError(w, http.StatusBadRequest, "bad_token", "invalid fcm token")
		return
	}
	_, err := h.pool.Exec(r.Context(), `UPDATE devices SET fcm_token = $2, last_active_at = now() WHERE id = $1 AND user_id = $3`, claims.DeviceID, req.FCMToken, claims.Subject)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to save push token")
		return
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *Handler) issueSessionTx(ctx context.Context, tx pgx.Tx, userID, deviceName, platform, userAgent string) (authResp, error) {
	var hardTTL time.Duration
	if platform == "web" {
		hardTTL = WebSessionDuration
	}
	return h.issueSessionTxWithCap(ctx, tx, userID, deviceName, platform, userAgent, hardTTL)
}

func (h *Handler) issueSessionTxWithCap(ctx context.Context, tx pgx.Tx, userID, deviceName, platform, userAgent string, hardTTL time.Duration) (authResp, error) {
	deviceID := uuid.NewString()
	sessID := uuid.NewString()
	familyID := uuid.NewString()
	if _, err := tx.Exec(ctx, `
		INSERT INTO devices (id, user_id, device_name, platform)
		VALUES ($1, $2, $3, $4)
	`, deviceID, userID, deviceName, platform); err != nil {
		return authResp{}, err
	}
	rawRefresh, refreshHash, err := GenerateRefreshToken()
	if err != nil {
		return authResp{}, err
	}
	now := time.Now()
	refreshExp := now.Add(h.refreshTTL)
	accessTTL := h.accessTTL
	var hardExp *time.Time
	if hardTTL > 0 {
		exp := now.Add(hardTTL)
		hardExp = &exp
		if exp.Before(refreshExp) {
			refreshExp = exp
		}
		if hardTTL < accessTTL {
			accessTTL = hardTTL
		}
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO sessions (id, user_id, device_id, family_id, refresh_hash, expires_at, hard_expires_at, user_agent)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`, sessID, userID, deviceID, familyID, refreshHash, refreshExp, hardExp, userAgent); err != nil {
		return authResp{}, err
	}
	access, err := SignJWT(h.jwtPriv, Claims{
		Subject:   userID,
		DeviceID:  deviceID,
		SessionID: sessID,
		Kind:      "access",
	}, accessTTL, now)
	if err != nil {
		return authResp{}, err
	}
	var sessionExpMs int64
	if hardExp != nil {
		sessionExpMs = hardExp.UnixMilli()
	}
	return authResp{
		AccessToken:        access,
		RefreshToken:       rawRefresh,
		ExpiresIn:          int64(accessTTL.Seconds()),
		SessionExpiresAtMs: sessionExpMs,
		DeviceID:           deviceID,
		SessionID:          sessID,
	}, nil
}
