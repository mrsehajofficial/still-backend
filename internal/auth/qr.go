package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	qrcode "github.com/skip2/go-qrcode"
	"github.com/stillapp/still/backend/internal/httputil"
)

const (
	// WebSessionDuration strictly caps every browser QR Connect session at 3 hours.
	WebSessionDuration = 3 * time.Hour
	qrChallengeTTL     = 3 * time.Minute

	qrStatusPending  = 0
	qrStatusApproved = 1
	qrStatusClaimed  = 2
	qrStatusExpired  = 3
)

const pairingAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

func generateQRSecret() (raw string, hash []byte, err error) {
	buf := make([]byte, 32)
	if _, err = rand.Read(buf); err != nil {
		return "", nil, err
	}
	raw = base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(raw))
	return raw, sum[:], nil
}

func hashQRToken(raw string) []byte {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return sum[:]
}

func generatePairingCode() (string, error) {
	raw := make([]byte, 8) // 40 bits entropy with 32-char Crockford-like alphabet
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	out := make([]byte, 8)
	for i, b := range raw {
		out[i] = pairingAlphabet[int(b)%len(pairingAlphabet)]
	}
	return string(out[:4]) + "-" + string(out[4:]), nil
}

func normalizePairingCode(raw string) string {
	clean := strings.ToUpper(strings.TrimSpace(raw))
	clean = strings.ReplaceAll(clean, "-", "")
	clean = strings.ReplaceAll(clean, " ", "")
	if len(clean) != 8 {
		return ""
	}
	for i := 0; i < len(clean); i++ {
		if !strings.ContainsRune(pairingAlphabet, rune(clean[i])) {
			return ""
		}
	}
	return clean[:4] + "-" + clean[4:]
}

func parseBrowserLabel(userAgent string) string {
	ua := strings.ToLower(userAgent)
	browser := "Browser"
	switch {
	case strings.Contains(ua, "edg/"):
		browser = "Edge"
	case strings.Contains(ua, "opr/") || strings.Contains(ua, "opera"):
		browser = "Opera"
	case strings.Contains(ua, "firefox/"):
		browser = "Firefox"
	case strings.Contains(ua, "chrome/") || strings.Contains(ua, "crios/"):
		browser = "Chrome"
	case strings.Contains(ua, "safari/"):
		browser = "Safari"
	}
	osName := "Web"
	switch {
	case strings.Contains(ua, "cros"):
		osName = "ChromeOS"
	case strings.Contains(ua, "android"):
		osName = "Android"
	case strings.Contains(ua, "iphone") || strings.Contains(ua, "ipad"):
		osName = "iOS"
	case strings.Contains(ua, "windows"):
		osName = "Windows"
	case strings.Contains(ua, "mac os") || strings.Contains(ua, "macintosh"):
		osName = "macOS"
	case strings.Contains(ua, "linux"):
		osName = "Linux"
	}
	return browser + " · " + osName
}

// buildQRSVG renders a crisp, self-contained inline SVG QR matrix with zero external assets.
func buildQRSVG(content string) (string, error) {
	q, err := qrcode.New(content, qrcode.Medium)
	if err != nil {
		return "", err
	}
	q.DisableBorder = false
	bm := q.Bitmap()
	n := len(bm)
	if n == 0 {
		return "", fmt.Errorf("empty qr bitmap")
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="240" height="240" shape-rendering="crispEdges" role="img" aria-label="Still Web Connect QR code">`, n, n)
	fmt.Fprintf(&sb, `<rect width="%d" height="%d" fill="#ffffff"/>`, n, n)
	sb.WriteString(`<path fill="#0b0c10" d="`)
	for y := 0; y < n; y++ {
		row := bm[y]
		for x := 0; x < len(row); x++ {
			if row[x] {
				fmt.Fprintf(&sb, "M%d,%dh1v1h-1z", x, y)
			}
		}
	}
	sb.WriteString(`"/></svg>`)
	return sb.String(), nil
}

// capSessionTTLs enforces hard expiry strictly across token refreshes (e.g., 3-hour browser sessions).
func capSessionTTLs(now time.Time, refreshTTL, accessTTL time.Duration, hardExpiresAt *time.Time, _ string) (time.Time, time.Duration, bool) {
	nextRefresh := now.Add(refreshTTL)
	nextAccess := accessTTL
	if hardExpiresAt != nil {
		remaining := time.Until(*hardExpiresAt)
		if !hardExpiresAt.After(now) || remaining <= 0 {
			return time.Time{}, 0, false
		}
		if hardExpiresAt.Before(nextRefresh) {
			nextRefresh = *hardExpiresAt
		}
		if remaining < nextAccess {
			nextAccess = remaining
		}
	}
	if nextAccess < time.Second {
		return time.Time{}, 0, false
	}
	return nextRefresh, nextAccess, true
}

func (h *Handler) qrApproveURL(challengeID, qrSecret string) string {
	base := h.publicBaseURL
	if base == "" {
		base = "https://still.publicvm.com"
	}
	u := base + "/web/approve?c=" + url.QueryEscape(challengeID) + "&s=" + url.QueryEscape(qrSecret)
	return u
}

func (h *Handler) StartQRLogin(w http.ResponseWriter, r *http.Request) {
	if !h.checkLimit(w, r, "qr_start", httputil.ClientIP(r), 15, time.Minute) {
		return
	}
	pollToken, pollHash, err := generateQRSecret()
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "crypto_error", "failed to create poll token")
		return
	}
	qrSecret, qrSecretHash, err := generateQRSecret()
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "crypto_error", "failed to create qr secret")
		return
	}
	pairingCode, err := generatePairingCode()
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "crypto_error", "failed to create pairing code")
		return
	}
	challengeID := uuid.NewString()
	browserLabel := parseBrowserLabel(r.UserAgent())
	ua := r.UserAgent()
	if len(ua) > 256 {
		ua = ua[:256]
	}
	expiresAt := time.Now().Add(qrChallengeTTL)

	if _, err := h.pool.Exec(r.Context(), `
		INSERT INTO qr_login_challenges (id, poll_token_hash, qr_secret_hash, pairing_code, browser_label, user_agent, status, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`, challengeID, pollHash, qrSecretHash, pairingCode, browserLabel, ua, qrStatusPending, expiresAt); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to store qr challenge")
		return
	}

	qrURL := h.qrApproveURL(challengeID, qrSecret)
	qrSVG, err := buildQRSVG(qrURL)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "qr_error", "failed to render qr code")
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	httputil.WriteJSON(w, http.StatusCreated, map[string]any{
		"challenge_id":         challengeID,
		"poll_token":           pollToken,
		"qr_url":               qrURL,
		"qr_svg":               qrSVG,
		"pairing_code":         pairingCode,
		"browser_label":        browserLabel,
		"expires_in_sec":       int(qrChallengeTTL.Seconds()),
		"session_duration_sec": int(WebSessionDuration.Seconds()),
	})
}

type qrActionReq struct {
	ChallengeID string `json:"challenge_id"`
	QRSecret    string `json:"qr_secret"`
	PairingCode string `json:"pairing_code"`
}

func (h *Handler) lookupPendingQR(ctx context.Context, req qrActionReq) (id, browserLabel, userAgent string, expiresAt time.Time, statusCode int, errCode, errMsg string) {
	if strings.TrimSpace(req.ChallengeID) != "" {
		if _, err := uuid.Parse(strings.TrimSpace(req.ChallengeID)); err != nil {
			return "", "", "", time.Time{}, http.StatusBadRequest, "bad_challenge", "invalid challenge id"
		}
		if strings.TrimSpace(req.QRSecret) == "" {
			return "", "", "", time.Time{}, http.StatusBadRequest, "bad_secret", "qr secret is required"
		}
		var secretHash []byte
		var status int
		err := h.pool.QueryRow(ctx, `
			SELECT id, qr_secret_hash, browser_label, user_agent, status, expires_at
			FROM qr_login_challenges WHERE id = $1
		`, strings.TrimSpace(req.ChallengeID)).Scan(&id, &secretHash, &browserLabel, &userAgent, &status, &expiresAt)
		if err != nil {
			return "", "", "", time.Time{}, http.StatusNotFound, "qr_not_found", "QR login code not found or expired"
		}
		if subtle.ConstantTimeCompare(hashQRToken(req.QRSecret), secretHash) != 1 {
			return "", "", "", time.Time{}, http.StatusUnauthorized, "invalid_qr", "QR verification secret mismatch"
		}
		if status != qrStatusPending || time.Now().After(expiresAt) {
			return "", "", "", time.Time{}, http.StatusGone, "qr_expired", "QR code already used or expired"
		}
		return id, browserLabel, userAgent, expiresAt, 0, "", ""
	}

	code := normalizePairingCode(req.PairingCode)
	if code == "" {
		return "", "", "", time.Time{}, http.StatusBadRequest, "bad_code", "enter a valid 8-character pairing code or scan QR link"
	}
	var status int
	err := h.pool.QueryRow(ctx, `
		SELECT id, browser_label, user_agent, status, expires_at
		FROM qr_login_challenges
		WHERE pairing_code = $1 AND status = $2 AND expires_at > now()
		ORDER BY created_at DESC LIMIT 1
	`, code, qrStatusPending).Scan(&id, &browserLabel, &userAgent, &status, &expiresAt)
	if err != nil {
		return "", "", "", time.Time{}, http.StatusNotFound, "qr_not_found", "pairing code not found or expired"
	}
	return id, browserLabel, userAgent, expiresAt, 0, "", ""
}

func (h *Handler) PreviewQRLogin(w http.ResponseWriter, r *http.Request) {
	claims, ok := ClaimsFromContext(r.Context())
	if !ok {
		httputil.WriteError(w, http.StatusUnauthorized, "unauthorized", "missing auth")
		return
	}
	if !h.checkLimit(w, r, "qr_preview", claims.Subject, 15, time.Minute) {
		return
	}
	var req qrActionReq
	if err := httputil.DecodeJSON(w, r, 8<<10, &req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_json", "invalid request body")
		return
	}
	id, browserLabel, _, expiresAt, st, code, msg := h.lookupPendingQR(r.Context(), req)
	if code != "" {
		httputil.WriteError(w, st, code, msg)
		return
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"challenge_id":         id,
		"browser_label":        browserLabel,
		"expires_at_ms":        expiresAt.UnixMilli(),
		"session_duration_sec": int(WebSessionDuration.Seconds()),
	})
}

func (h *Handler) ApproveQRLogin(w http.ResponseWriter, r *http.Request) {
	claims, ok := ClaimsFromContext(r.Context())
	if !ok {
		httputil.WriteError(w, http.StatusUnauthorized, "unauthorized", "missing auth")
		return
	}
	if !h.checkLimit(w, r, "qr_approve", claims.Subject, 8, time.Minute) {
		return
	}
	var req qrActionReq
	if err := httputil.DecodeJSON(w, r, 8<<10, &req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_json", "invalid request body")
		return
	}
	id, browserLabel, browserUA, _, st, code, msg := h.lookupPendingQR(r.Context(), req)
	if code != "" {
		httputil.WriteError(w, st, code, msg)
		return
	}

	var user UserDTO
	var reelsFree time.Time
	err := h.pool.QueryRow(r.Context(), `
		SELECT id, email, username, display_name, bio, COALESCE(avatar_key, ''), status_text,
		       totp_enabled, is_private, show_read_rcpts, show_typing, show_last_seen, reels_free_since
		FROM users WHERE id = $1
	`, claims.Subject).Scan(
		&user.ID, &user.Email, &user.Username, &user.DisplayName, &user.Bio, &user.AvatarKey, &user.StatusText,
		&user.TOTPEnabled, &user.IsPrivate, &user.ShowReadRcpts, &user.ShowTyping, &user.ShowLastSeen, &reelsFree,
	)
	if err != nil {
		httputil.WriteError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	user.ReelsFreeSince = reelsFree.UnixMilli()

	tx, err := h.pool.Begin(r.Context())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "database unavailable")
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()

	// Lock the pending challenge row to prevent double-approval races.
	var curStatus int
	var curExp time.Time
	if err := tx.QueryRow(r.Context(), `
		SELECT status, expires_at FROM qr_login_challenges WHERE id = $1 FOR UPDATE
	`, id).Scan(&curStatus, &curExp); err != nil || curStatus != qrStatusPending || time.Now().After(curExp) {
		slog.Warn("qr_approve_rejected", "challenge_id", id, "status", curStatus, "err", err)
		httputil.WriteError(w, http.StatusGone, "qr_expired", "QR code already used or expired")
		return
	}

	resp, err := h.issueSessionTxWithCap(r.Context(), tx, user.ID, browserLabel, "web", browserUA, WebSessionDuration)
	if err != nil {
		slog.Error("qr_approve_session_failed", "challenge_id", id, "err", err)
		httputil.WriteError(w, http.StatusInternalServerError, "session_error", "failed to create browser session")
		return
	}
	resp.User = &user
	rawJSON, err := json.Marshal(resp)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "encode_error", "failed to encode session")
		return
	}
	sealed, err := EncryptSecret(h.totpEncKey, string(rawJSON))
	if err != nil {
		slog.Error("qr_approve_encrypt_failed", "challenge_id", id, "err", err)
		httputil.WriteError(w, http.StatusInternalServerError, "crypto_error", "failed to seal session handoff")
		return
	}

	if _, err := tx.Exec(r.Context(), `
		UPDATE qr_login_challenges
		SET status = $2, approved_user_id = $3, approved_device_id = $4, approved_session_id = $5, approved_payload_enc = $6
		WHERE id = $1
	`, id, qrStatusApproved, user.ID, resp.DeviceID, resp.SessionID, sealed); err != nil {
		slog.Error("qr_approve_update_failed", "challenge_id", id, "err", err)
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to approve qr login")
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		slog.Error("qr_approve_commit_failed", "challenge_id", id, "err", err)
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "commit failed")
		return
	}

	slog.Info("qr_login_approved", "challenge_id", id, "device_id", resp.DeviceID, "browser", browserLabel)
	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":                    true,
		"browser_label":         browserLabel,
		"device_id":             resp.DeviceID,
		"session_expires_at_ms": resp.SessionExpiresAtMs,
	})
}

func qrExpiredReason(found bool, status int, pastExpiry bool) string {
	if !found {
		return "not_found"
	}
	if status == qrStatusClaimed {
		return "claimed"
	}
	if status == qrStatusExpired || (status == qrStatusPending && pastExpiry) {
		return "ttl_expired"
	}
	return "expired"
}

func (h *Handler) PollQRLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !h.checkLimit(w, r, "qr_poll", httputil.ClientIP(r), 90, time.Minute) {
		return
	}
	challengeID := strings.TrimSpace(r.URL.Query().Get("challenge_id"))
	if _, err := uuid.Parse(challengeID); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_challenge", "invalid challenge id")
		return
	}
	pollToken := strings.TrimSpace(r.Header.Get("X-QR-Poll-Token"))
	if pollToken == "" {
		httputil.WriteError(w, http.StatusUnauthorized, "missing_poll_token", "missing X-QR-Poll-Token header")
		return
	}

	var pollHash []byte
	var status int
	var expiresAt time.Time
	err := h.pool.QueryRow(r.Context(), `
		SELECT poll_token_hash, status, expires_at
		FROM qr_login_challenges WHERE id = $1
	`, challengeID).Scan(&pollHash, &status, &expiresAt)
	if err != nil {
		httputil.WriteJSON(w, http.StatusOK, map[string]any{"status": "expired", "reason": qrExpiredReason(false, 0, false)})
		return
	}
	if subtle.ConstantTimeCompare(hashQRToken(pollToken), pollHash) != 1 {
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_poll_token", "invalid poll token")
		return
	}

	if status == qrStatusPending {
		if time.Now().After(expiresAt) {
			_, _ = h.pool.Exec(r.Context(), `UPDATE qr_login_challenges SET status = $2 WHERE id = $1`, challengeID, qrStatusExpired)
			httputil.WriteJSON(w, http.StatusOK, map[string]any{"status": "expired", "reason": qrExpiredReason(true, status, true)})
			return
		}
		rem := int(time.Until(expiresAt).Seconds())
		if rem < 0 {
			rem = 0
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{"status": "pending", "expires_in_sec": rem})
		return
	}
	if status != qrStatusApproved {
		httputil.WriteJSON(w, http.StatusOK, map[string]any{"status": "expired", "reason": qrExpiredReason(true, status, false)})
		return
	}

	// Atomically read the pre-update encrypted payload under row lock, decrypt it,
	// and only then mark claimed + wipe approved_payload_enc.
	// Note: PostgreSQL UPDATE ... SET col = NULL ... RETURNING col returns NULL (post-update).
	tx, err := h.pool.Begin(r.Context())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "database unavailable")
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()

	var sealed []byte
	err = tx.QueryRow(r.Context(), `
		SELECT approved_payload_enc
		FROM qr_login_challenges
		WHERE id = $1 AND status = $2 AND approved_payload_enc IS NOT NULL
		FOR UPDATE
	`, challengeID, qrStatusApproved).Scan(&sealed)
	if err != nil || len(sealed) == 0 {
		slog.Warn("qr_poll_claim_miss", "challenge_id", challengeID, "sealed_len", len(sealed), "err", err)
		httputil.WriteJSON(w, http.StatusOK, map[string]any{"status": "expired", "reason": "claimed"})
		return
	}

	plain, err := DecryptSecret(h.totpEncKey, sealed)
	if err != nil {
		slog.Error("qr_poll_decrypt_failed", "challenge_id", challengeID, "err", err)
		httputil.WriteError(w, http.StatusInternalServerError, "crypto_error", "failed to open session handoff")
		return
	}
	var resp authResp
	if err := json.Unmarshal([]byte(plain), &resp); err != nil {
		slog.Error("qr_poll_decode_failed", "challenge_id", challengeID, "err", err)
		httputil.WriteError(w, http.StatusInternalServerError, "decode_error", "corrupt session handoff")
		return
	}

	if _, err := tx.Exec(r.Context(), `
		UPDATE qr_login_challenges
		SET status = $2, approved_payload_enc = NULL
		WHERE id = $1
	`, challengeID, qrStatusClaimed); err != nil {
		slog.Error("qr_poll_wipe_failed", "challenge_id", challengeID, "err", err)
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to finalize login handoff")
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		slog.Error("qr_poll_commit_failed", "challenge_id", challengeID, "err", err)
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "commit failed")
		return
	}

	slog.Info("qr_login_claimed", "challenge_id", challengeID, "device_id", resp.DeviceID)
	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"status":                "approved",
		"access_token":          resp.AccessToken,
		"refresh_token":         resp.RefreshToken,
		"expires_in":            resp.ExpiresIn,
		"session_expires_at_ms": resp.SessionExpiresAtMs,
		"device_id":             resp.DeviceID,
		"session_id":            resp.SessionID,
		"user":                  resp.User,
	})
}
