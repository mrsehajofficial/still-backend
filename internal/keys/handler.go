package keys

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stillapp/still/backend/internal/auth"
	"github.com/stillapp/still/backend/internal/httputil"
	"github.com/stillapp/still/backend/internal/ratelimit"
)

const (
	kindSignedPreKey  = 1
	kindOneTimePreKey = 2
	kindKyberPreKey   = 3
)

type Handler struct {
	pool    *pgxpool.Pool
	limiter *ratelimit.Limiter
}

func NewHandler(pool *pgxpool.Pool, limiter *ratelimit.Limiter) *Handler {
	return &Handler{pool: pool, limiter: limiter}
}

type uploadBundleReq struct {
	RegistrationID int           `json:"registration_id"`
	IdentityKey    string        `json:"identity_key"` // base64
	SignedPreKey   signedPKInput `json:"signed_prekey"`
	KyberPreKey    *signedPKInput `json:"kyber_prekey,omitempty"`
	OneTimePreKeys []otpkInput   `json:"one_time_prekeys"`
}

type signedPKInput struct {
	KeyID     int    `json:"key_id"`
	PublicKey string `json:"public_key"`
	Signature string `json:"signature"`
}

type otpkInput struct {
	KeyID     int    `json:"key_id"`
	PublicKey string `json:"public_key"`
}

type deviceBundleResp struct {
	DeviceID       string         `json:"device_id"`
	RegistrationID int            `json:"registration_id"`
	IdentityKey    string         `json:"identity_key"`
	SignedPreKey   *signedPKInput `json:"signed_prekey,omitempty"`
	KyberPreKey    *signedPKInput `json:"kyber_prekey,omitempty"`
	OneTimePreKey  *otpkInput     `json:"one_time_prekey,omitempty"`
}

func (h *Handler) canFetchBundles(ctx context.Context, callerID, targetID string) (bool, error) {
	if callerID == targetID {
		return true, nil
	}
	var blocked bool
	if err := h.pool.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM friendships
			WHERE status = 3
			  AND ((requester_id = $1 AND addressee_id = $2) OR (requester_id = $2 AND addressee_id = $1))
		)
	`, callerID, targetID).Scan(&blocked); err != nil {
		return false, err
	}
	if blocked {
		return false, nil
	}
	var related bool
	err := h.pool.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM conversation_members a
			JOIN conversation_members b ON b.conversation_id = a.conversation_id
			WHERE a.user_id = $1 AND b.user_id = $2
		) OR EXISTS(
			SELECT 1 FROM friendships f
			WHERE f.status IN (1, 2)
			  AND ((f.requester_id = $1 AND f.addressee_id = $2) OR (f.requester_id = $2 AND f.addressee_id = $1))
		)
	`, callerID, targetID).Scan(&related)
	return related, err
}

func (h *Handler) UploadBundle(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	if h.limiter != nil {
		ok, err := h.limiter.Allow(r.Context(), "keys_upload", claims.DeviceID, 20, time.Minute)
		if err != nil {
			httputil.WriteError(w, http.StatusServiceUnavailable, "rate_limit_unavailable", "temporary server error")
			return
		}
		if !ok {
			httputil.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many key bundle uploads")
			return
		}
	}
	var req uploadBundleReq
	if err := httputil.DecodeJSON(w, r, 512<<10, &req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_json", "invalid key bundle")
		return
	}
	identKey, err := base64.StdEncoding.DecodeString(req.IdentityKey)
	if err != nil || len(identKey) == 0 || len(identKey) > 128 {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_identity_key", "invalid identity key encoding")
		return
	}
	spkPub, err := base64.StdEncoding.DecodeString(req.SignedPreKey.PublicKey)
	spkSig, err2 := base64.StdEncoding.DecodeString(req.SignedPreKey.Signature)
	if err != nil || err2 != nil || len(spkPub) == 0 || len(spkPub) > 128 || len(spkSig) < 32 || len(spkSig) > 128 {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_signed_prekey", "invalid signed prekey encoding")
		return
	}
	var kyberPub, kyberSig []byte
	if req.KyberPreKey != nil {
		kyberPub, err = base64.StdEncoding.DecodeString(req.KyberPreKey.PublicKey)
		kyberSig, err2 = base64.StdEncoding.DecodeString(req.KyberPreKey.Signature)
		if err != nil || err2 != nil || len(kyberPub) < 32 || len(kyberPub) > 2048 || len(kyberSig) < 32 || len(kyberSig) > 128 {
			httputil.WriteError(w, http.StatusBadRequest, "invalid_kyber_prekey", "invalid kyber-1024 prekey encoding")
			return
		}
	}
	if len(req.OneTimePreKeys) > 200 {
		httputil.WriteError(w, http.StatusBadRequest, "too_many_prekeys", "upload at most 200 one-time prekeys per batch")
		return
	}

	tx, err := h.pool.Begin(r.Context())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "database unavailable")
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()

	tag, err := tx.Exec(r.Context(), `
		UPDATE devices
		SET identity_key = $2, registration_id = $3, last_key_upload_at = now(), last_active_at = now()
		WHERE id = $1 AND user_id = $4 AND revoked_at IS NULL
	`, claims.DeviceID, identKey, req.RegistrationID, claims.Subject)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to save identity key")
		return
	}
	if tag.RowsAffected() == 0 {
		httputil.WriteError(w, http.StatusUnauthorized, "device_revoked", "device is no longer active")
		return
	}
	// Replace signed prekey atomically (kind=1).
	_, _ = tx.Exec(r.Context(), `DELETE FROM prekeys WHERE device_id = $1 AND kind = $2`, claims.DeviceID, kindSignedPreKey)
	if _, err := tx.Exec(r.Context(), `
		INSERT INTO prekeys (device_id, key_id, kind, public_key, signature)
		VALUES ($1, $2, $3, $4, $5)
	`, claims.DeviceID, req.SignedPreKey.KeyID, kindSignedPreKey, spkPub, spkSig); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to store signed prekey")
		return
	}
	// Replace last-resort Kyber-1024 signed prekey atomically (kind=3) when provided.
	if req.KyberPreKey != nil {
		_, _ = tx.Exec(r.Context(), `DELETE FROM prekeys WHERE device_id = $1 AND kind = $2`, claims.DeviceID, kindKyberPreKey)
		if _, err := tx.Exec(r.Context(), `
			INSERT INTO prekeys (device_id, key_id, kind, public_key, signature)
			VALUES ($1, $2, $3, $4, $5)
		`, claims.DeviceID, req.KyberPreKey.KeyID, kindKyberPreKey, kyberPub, kyberSig); err != nil {
			httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to store kyber prekey")
			return
		}
	}
	for _, k := range req.OneTimePreKeys {
		pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil || len(pub) == 0 || len(pub) > 128 {
			continue
		}
		_, _ = tx.Exec(r.Context(), `
			INSERT INTO prekeys (device_id, key_id, kind, public_key)
			VALUES ($1, $2, $3, $4)
			ON CONFLICT (device_id, kind, key_id) DO NOTHING
		`, claims.DeviceID, k.KeyID, kindOneTimePreKey, pub)
	}
	if err := tx.Commit(r.Context()); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "commit failed")
		return
	}
	var remaining int
	_ = h.pool.QueryRow(r.Context(), `
		SELECT count(*) FROM prekeys WHERE device_id = $1 AND kind = $2 AND consumed_at IS NULL
	`, claims.DeviceID, kindOneTimePreKey).Scan(&remaining)
	httputil.WriteJSON(w, http.StatusOK, map[string]int{"remaining_one_time_prekeys": remaining})
}

func (h *Handler) GetKeyStatus(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	var remaining int
	var hasKyber bool
	_ = h.pool.QueryRow(r.Context(), `
		SELECT count(*) FROM prekeys WHERE device_id = $1 AND kind = $2 AND consumed_at IS NULL
	`, claims.DeviceID, kindOneTimePreKey).Scan(&remaining)
	_ = h.pool.QueryRow(r.Context(), `
		SELECT EXISTS(SELECT 1 FROM prekeys WHERE device_id = $1 AND kind = $2)
	`, claims.DeviceID, kindKyberPreKey).Scan(&hasKyber)
	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"remaining_one_time_prekeys": remaining,
		"has_kyber_prekey":           hasKyber,
	})
}

const maxDeviceIDFilter = 50

func parseDeviceIDFilter(raw string) ([]string, string, string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, "", ""
	}
	seen := make(map[string]struct{})
	var ids []string
	for _, part := range strings.Split(trimmed, ",") {
		id := strings.TrimSpace(part)
		if id == "" {
			continue
		}
		if _, err := uuid.Parse(id); err != nil {
			return nil, "bad_device_id", "invalid device id filter"
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			ids = append(ids, id)
			if len(ids) > maxDeviceIDFilter {
				return nil, "too_many_device_ids", "at most 50 device_ids allowed"
			}
		}
	}
	return ids, "", ""
}

// FetchUserBundles returns active device key bundles for a related user and atomically consumes one OTPK per complete PQXDH device.
// Supports optional ?device_ids=uuid1,uuid2 so callers only fetch/consume OTPKs for missing-session devices.
func (h *Handler) FetchUserBundles(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	targetUserID := chi.URLParam(r, "userId")
	if _, err := uuid.Parse(targetUserID); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_id", "invalid user id")
		return
	}
	deviceIDFilter, errCode, errMsg := parseDeviceIDFilter(r.URL.Query().Get("device_ids"))
	if errCode != "" {
		httputil.WriteError(w, http.StatusBadRequest, errCode, errMsg)
		return
	}
	if h.limiter != nil {
		ok, err := h.limiter.Allow(r.Context(), "keys_fetch", claims.Subject, 60, time.Minute)
		if err != nil {
			httputil.WriteError(w, http.StatusServiceUnavailable, "rate_limit_unavailable", "temporary server error")
			return
		}
		if !ok {
			httputil.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many prekey fetches")
			return
		}
	}
	allowed, err := h.canFetchBundles(r.Context(), claims.Subject, targetUserID)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "authorization check failed")
		return
	}
	if !allowed {
		httputil.WriteError(w, http.StatusForbidden, "forbidden", "not authorized to fetch prekey bundle for this user")
		return
	}

	tx, err := h.pool.Begin(r.Context())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "database unavailable")
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()

	var rows pgx.Rows
	if len(deviceIDFilter) > 0 {
		rows, err = tx.Query(r.Context(), `
			SELECT id, registration_id, identity_key
			FROM devices
			WHERE user_id = $1 AND revoked_at IS NULL AND identity_key IS NOT NULL AND id = ANY($2::uuid[])
		`, targetUserID, deviceIDFilter)
	} else {
		rows, err = tx.Query(r.Context(), `
			SELECT id, registration_id, identity_key
			FROM devices
			WHERE user_id = $1 AND revoked_at IS NULL AND identity_key IS NOT NULL
		`, targetUserID)
	}
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to load devices")
		return
	}
	type devRow struct {
		id    string
		regID int
		ident []byte
	}
	var devs []devRow
	for rows.Next() {
		var d devRow
		if err := rows.Scan(&d.id, &d.regID, &d.ident); err == nil {
			devs = append(devs, d)
		}
	}
	rows.Close()

	bundles := make([]deviceBundleResp, 0, len(devs))
	for _, d := range devs {
		b := deviceBundleResp{
			DeviceID:       d.id,
			RegistrationID: d.regID,
			IdentityKey:    base64.StdEncoding.EncodeToString(d.ident),
		}
		var spkID int
		var spkPub, spkSig []byte
		if err := tx.QueryRow(r.Context(), `
			SELECT key_id, public_key, signature FROM prekeys
			WHERE device_id = $1 AND kind = $2 ORDER BY id DESC LIMIT 1
		`, d.id, kindSignedPreKey).Scan(&spkID, &spkPub, &spkSig); err == nil {
			b.SignedPreKey = &signedPKInput{
				KeyID:     spkID,
				PublicKey: base64.StdEncoding.EncodeToString(spkPub),
				Signature: base64.StdEncoding.EncodeToString(spkSig),
			}
		}
		var kpkID int
		var kpkPub, kpkSig []byte
		if err := tx.QueryRow(r.Context(), `
			SELECT key_id, public_key, signature FROM prekeys
			WHERE device_id = $1 AND kind = $2 ORDER BY id DESC LIMIT 1
		`, d.id, kindKyberPreKey).Scan(&kpkID, &kpkPub, &kpkSig); err == nil {
			b.KyberPreKey = &signedPKInput{
				KeyID:     kpkID,
				PublicKey: base64.StdEncoding.EncodeToString(kpkPub),
				Signature: base64.StdEncoding.EncodeToString(kpkSig),
			}
		}
		// Atomically pop one unconsumed OTPK only when the device has a complete PQXDH bundle.
		if b.SignedPreKey != nil && b.KyberPreKey != nil {
			var otpkRowID int64
			var otpkID int
			var otpkPub []byte
			if err := tx.QueryRow(r.Context(), `
				SELECT id, key_id, public_key FROM prekeys
				WHERE device_id = $1 AND kind = $2 AND consumed_at IS NULL
				ORDER BY id ASC LIMIT 1 FOR UPDATE SKIP LOCKED
			`, d.id, kindOneTimePreKey).Scan(&otpkRowID, &otpkID, &otpkPub); err == nil {
				_, _ = tx.Exec(r.Context(), `UPDATE prekeys SET consumed_at = now() WHERE id = $1`, otpkRowID)
				b.OneTimePreKey = &otpkInput{
					KeyID:     otpkID,
					PublicKey: base64.StdEncoding.EncodeToString(otpkPub),
				}
			}
		}
		bundles = append(bundles, b)
	}
	if err := tx.Commit(r.Context()); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "commit failed")
		return
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]any{"user_id": targetUserID, "devices": bundles})
}
