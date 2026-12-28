package keys

import (
	"encoding/base64"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stillapp/still/backend/internal/auth"
	"github.com/stillapp/still/backend/internal/httputil"
)

type Handler struct {
	pool *pgxpool.Pool
}

func NewHandler(pool *pgxpool.Pool) *Handler {
	return &Handler{pool: pool}
}

type uploadBundleReq struct {
	RegistrationID int           `json:"registration_id"`
	IdentityKey    string        `json:"identity_key"` // base64
	SignedPreKey   signedPKInput `json:"signed_prekey"`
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
	OneTimePreKey  *otpkInput     `json:"one_time_prekey,omitempty"`
}

func (h *Handler) UploadBundle(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	var req uploadBundleReq
	if err := httputil.DecodeJSON(w, r, 256<<10, &req); err != nil {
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
	if err != nil || err2 != nil || len(spkPub) == 0 || len(spkSig) == 0 {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_signed_prekey", "invalid signed prekey encoding")
		return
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

	if _, err := tx.Exec(r.Context(), `
		UPDATE devices SET identity_key = $2, registration_id = $3, last_active_at = now()
		WHERE id = $1 AND user_id = $4 AND revoked_at IS NULL
	`, claims.DeviceID, identKey, req.RegistrationID, claims.Subject); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to save identity key")
		return
	}
	// Replace signed prekey atomically (kind=1).
	_, _ = tx.Exec(r.Context(), `DELETE FROM prekeys WHERE device_id = $1 AND kind = 1`, claims.DeviceID)
	if _, err := tx.Exec(r.Context(), `
		INSERT INTO prekeys (device_id, key_id, kind, public_key, signature)
		VALUES ($1, $2, 1, $3, $4)
	`, claims.DeviceID, req.SignedPreKey.KeyID, spkPub, spkSig); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to store signed prekey")
		return
	}
	for _, k := range req.OneTimePreKeys {
		pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil || len(pub) == 0 {
			continue
		}
		_, _ = tx.Exec(r.Context(), `
			INSERT INTO prekeys (device_id, key_id, kind, public_key)
			VALUES ($1, $2, 2, $3)
			ON CONFLICT (device_id, kind, key_id) DO NOTHING
		`, claims.DeviceID, k.KeyID, pub)
	}
	if err := tx.Commit(r.Context()); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "commit failed")
		return
	}
	var remaining int
	_ = h.pool.QueryRow(r.Context(), `SELECT count(*) FROM prekeys WHERE device_id = $1 AND kind = 2 AND consumed_at IS NULL`, claims.DeviceID).Scan(&remaining)
	httputil.WriteJSON(w, http.StatusOK, map[string]int{"remaining_one_time_prekeys": remaining})
}

// FetchUserBundles returns active device key bundles for a user and atomically consumes one OTPK per device.
func (h *Handler) FetchUserBundles(w http.ResponseWriter, r *http.Request) {
	targetUserID := chi.URLParam(r, "userId")
	if _, err := uuid.Parse(targetUserID); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_id", "invalid user id")
		return
	}

	tx, err := h.pool.Begin(r.Context())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "database unavailable")
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()

	rows, err := tx.Query(r.Context(), `
		SELECT id, registration_id, identity_key
		FROM devices
		WHERE user_id = $1 AND revoked_at IS NULL AND identity_key IS NOT NULL
	`, targetUserID)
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
			WHERE device_id = $1 AND kind = 1 ORDER BY id DESC LIMIT 1
		`, d.id).Scan(&spkID, &spkPub, &spkSig); err == nil {
			b.SignedPreKey = &signedPKInput{
				KeyID:     spkID,
				PublicKey: base64.StdEncoding.EncodeToString(spkPub),
				Signature: base64.StdEncoding.EncodeToString(spkSig),
			}
		}
		// Atomically pop one unconsumed OTPK without blocking concurrent senders.
		var otpkRowID int64
		var otpkID int
		var otpkPub []byte
		if err := tx.QueryRow(r.Context(), `
			SELECT id, key_id, public_key FROM prekeys
			WHERE device_id = $1 AND kind = 2 AND consumed_at IS NULL
			ORDER BY id ASC LIMIT 1 FOR UPDATE SKIP LOCKED
		`, d.id).Scan(&otpkRowID, &otpkID, &otpkPub); err == nil {
			_, _ = tx.Exec(r.Context(), `UPDATE prekeys SET consumed_at = now() WHERE id = $1`, otpkRowID)
			b.OneTimePreKey = &otpkInput{
				KeyID:     otpkID,
				PublicKey: base64.StdEncoding.EncodeToString(otpkPub),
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
