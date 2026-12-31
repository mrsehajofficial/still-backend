package media

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stillapp/still/backend/internal/auth"
	"github.com/stillapp/still/backend/internal/httputil"
	"github.com/stillapp/still/backend/internal/ratelimit"
)

type Handler struct {
	pool           *pgxpool.Pool
	driver         string
	localDir       string
	s3             *S3Store
	publicBaseURL  string
	signingKey     []byte
	maxUploadBytes int64
	limiter        *ratelimit.Limiter
	log            *slog.Logger
}

func (h *Handler) SetLimiter(l *ratelimit.Limiter) {
	h.limiter = l
}

func (h *Handler) SetLogger(l *slog.Logger) {
	h.log = l
}

func (h *Handler) SetS3Store(store *S3Store) {
	h.s3 = store
}

// RemoveBlob deletes a stored encrypted blob file from local disk or S3/R2.
func (h *Handler) RemoveBlob(objectKey string) {
	if err := validateObjectKey(objectKey); err != nil {
		return
	}
	if h.driver == "s3" {
		if h.s3 == nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if err := h.s3.DeleteObject(ctx, objectKey); err != nil && h.log != nil {
			h.log.Warn("s3_blob_delete_failed", "object_key", objectKey, "err", err)
		}
		return
	}
	if h.driver != "local" {
		return
	}
	_ = os.Remove(filepath.Join(h.localDir, objectKey))
}

// VerifyAndConsumeS3Upload verifies a direct-to-S3/R2 upload via HEAD.
// Returns (true, nil) if present with the expected size, (false, nil) if missing
// or deleted due to size mismatch, or (false, err) on transient storage error.
func (h *Handler) VerifyAndConsumeS3Upload(ctx context.Context, objectKey string, expectedSize int64) (bool, error) {
	if h.s3 == nil {
		return false, errors.New("s3 store not configured")
	}
	actualSize, err := h.s3.HeadObject(ctx, objectKey)
	if err != nil {
		if errors.Is(err, ErrObjectNotFound) {
			return false, nil
		}
		return false, err
	}
	if actualSize != expectedSize {
		_ = h.s3.DeleteObject(ctx, objectKey)
		return false, nil
	}
	return true, nil
}

func NewHandler(pool *pgxpool.Pool, driver, localDir, publicBaseURL string, signingKey []byte, maxUploadBytes int64) (*Handler, error) {
	driver = strings.ToLower(strings.TrimSpace(driver))
	switch driver {
	case "local":
		if err := os.MkdirAll(localDir, 0o700); err != nil {
			return nil, fmt.Errorf("create local blob dir: %w", err)
		}
	case "s3":
		// Caller must attach an initialized *S3Store via SetS3Store.
	default:
		return nil, fmt.Errorf("unsupported STILL_STORAGE_DRIVER %q (expected \"local\" or \"s3\")", driver)
	}
	return &Handler{
		pool:           pool,
		driver:         driver,
		localDir:       localDir,
		publicBaseURL:  strings.TrimRight(publicBaseURL, "/"),
		signingKey:     signingKey,
		maxUploadBytes: maxUploadBytes,
	}, nil
}

func (h *Handler) signURL(method, objectKey string, exp int64) string {
	mac := hmac.New(sha256.New, h.signingKey)
	mac.Write([]byte(fmt.Sprintf("%s:%s:%d", method, objectKey, exp)))
	return hex.EncodeToString(mac.Sum(nil))
}

func (h *Handler) verifySig(method, objectKey, expStr, sig string) bool {
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return false
	}
	expected := h.signURL(method, objectKey, exp)
	return hmac.Equal([]byte(expected), []byte(sig))
}

// CreateUpload issues a presigned upload URL for an encrypted attachment blob.
func (h *Handler) CreateUpload(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	if h.limiter != nil {
		ok, err := h.limiter.Allow(r.Context(), "media_upload", claims.Subject, 30, time.Minute)
		if err != nil {
			httputil.WriteError(w, http.StatusServiceUnavailable, "rate_limit_unavailable", "temporary server error")
			return
		}
		if !ok {
			httputil.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many uploads, slow down")
			return
		}
	}
	var req struct {
		ConversationID string `json:"conversation_id"`
		SizeBytes      int64  `json:"size_bytes"`
	}
	if err := httputil.DecodeJSON(w, r, 4<<10, &req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_json", "invalid request")
		return
	}
	if req.SizeBytes <= 0 || req.SizeBytes > h.maxUploadBytes {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_size", fmt.Sprintf("file must be 1..%d bytes", h.maxUploadBytes))
		return
	}
	var isMember bool
	_ = h.pool.QueryRow(r.Context(), `
		SELECT EXISTS(SELECT 1 FROM conversation_members WHERE conversation_id = $1 AND user_id = $2)
	`, req.ConversationID, claims.Subject).Scan(&isMember)
	if !isMember {
		httputil.WriteError(w, http.StatusForbidden, "forbidden", "not a conversation member")
		return
	}

	objectKey := uuid.NewString() + ".enc"
	var attachmentID string
	err := h.pool.QueryRow(r.Context(), `
		INSERT INTO attachments (owner_id, conversation_id, object_key, size_bytes)
		VALUES ($1, $2, $3, $4) RETURNING id
	`, claims.Subject, req.ConversationID, objectKey, req.SizeBytes).Scan(&attachmentID)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to register attachment")
		return
	}

	var uploadURL string
	var exp int64
	if h.driver == "s3" {
		if h.s3 == nil {
			httputil.WriteError(w, http.StatusServiceUnavailable, "storage_unavailable", "object storage not configured")
			return
		}
		var sErr error
		uploadURL, exp, sErr = h.s3.PresignPut(objectKey, 15*time.Minute)
		if sErr != nil {
			httputil.WriteError(w, http.StatusInternalServerError, "sign_error", "failed to sign upload URL")
			return
		}
	} else {
		exp = time.Now().Add(15 * time.Minute).Unix()
		sig := h.signURL("PUT", objectKey, exp)
		uploadURL = fmt.Sprintf("%s/v1/media/blob/%s?exp=%d&sig=%s", h.publicBaseURL, objectKey, exp, sig)
	}
	httputil.WriteJSON(w, http.StatusCreated, map[string]any{
		"attachment_id": attachmentID,
		"object_key":    objectKey,
		"upload_url":    uploadURL,
		"expires_at":    exp,
	})
}

func (h *Handler) GetDownloadURL(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	objectKey := chi.URLParam(r, "objectKey")
	if err := validateObjectKey(objectKey); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_key", err.Error())
		return
	}
	if h.driver == "s3" {
		if h.s3 == nil {
			httputil.WriteError(w, http.StatusServiceUnavailable, "storage_unavailable", "object storage not configured")
			return
		}
		var expectedSize int64
		var uploadedAt *time.Time
		if err := h.pool.QueryRow(r.Context(), `
			SELECT a.size_bytes, a.uploaded_at FROM attachments a
			JOIN conversation_members cm ON cm.conversation_id = a.conversation_id
			WHERE a.object_key = $1 AND cm.user_id = $2
		`, objectKey, claims.Subject).Scan(&expectedSize, &uploadedAt); err != nil {
			httputil.WriteError(w, http.StatusForbidden, "forbidden", "attachment unavailable")
			return
		}
		if uploadedAt == nil {
			ok, err := h.VerifyAndConsumeS3Upload(r.Context(), objectKey, expectedSize)
			if err != nil {
				if h.log != nil {
					h.log.Warn("s3_head_verify_failed", "object_key", objectKey, "err", err)
				}
				httputil.WriteError(w, http.StatusBadGateway, "storage_unavailable", "storage temporarily unavailable")
				return
			}
			if !ok {
				httputil.WriteError(w, http.StatusNotFound, "not_uploaded", "attachment not yet uploaded")
				return
			}
			_, _ = h.pool.Exec(r.Context(), `
				UPDATE attachments SET uploaded_at = now()
				WHERE object_key = $1 AND uploaded_at IS NULL
			`, objectKey)
		}
		url, exp, err := h.s3.PresignGet(objectKey, 15*time.Minute)
		if err != nil {
			httputil.WriteError(w, http.StatusInternalServerError, "sign_error", "failed to sign download URL")
			return
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"download_url": url,
			"expires_at":   exp,
		})
		return
	}
	var allowed bool
	_ = h.pool.QueryRow(r.Context(), `
		SELECT EXISTS(
			SELECT 1 FROM attachments a
			JOIN conversation_members cm ON cm.conversation_id = a.conversation_id
			WHERE a.object_key = $1 AND cm.user_id = $2 AND a.uploaded_at IS NOT NULL
		)
	`, objectKey, claims.Subject).Scan(&allowed)
	if !allowed {
		httputil.WriteError(w, http.StatusForbidden, "forbidden", "attachment unavailable")
		return
	}
	exp := time.Now().Add(15 * time.Minute).Unix()
	sig := h.signURL("GET", objectKey, exp)
	url := fmt.Sprintf("%s/v1/media/blob/%s?exp=%d&sig=%s", h.publicBaseURL, objectKey, exp, sig)
	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"download_url": url,
		"expires_at":   exp,
	})
}

func (h *Handler) PutBlobLocal(w http.ResponseWriter, r *http.Request) {
	objectKey := chi.URLParam(r, "objectKey")
	if err := validateObjectKey(objectKey); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_key", err.Error())
		return
	}
	if !h.verifySig("PUT", objectKey, r.URL.Query().Get("exp"), r.URL.Query().Get("sig")) {
		httputil.WriteError(w, http.StatusForbidden, "invalid_signature", "upload URL expired or invalid")
		return
	}
	var expectedSize int64
	var uploadedAt *time.Time
	if err := h.pool.QueryRow(r.Context(), `SELECT size_bytes, uploaded_at FROM attachments WHERE object_key = $1`, objectKey).Scan(&expectedSize, &uploadedAt); err != nil {
		httputil.WriteError(w, http.StatusNotFound, "not_found", "attachment record missing")
		return
	}
	if uploadedAt != nil {
		httputil.WriteError(w, http.StatusConflict, "already_uploaded", "upload ticket already used")
		return
	}
	if expectedSize <= 0 || expectedSize > h.maxUploadBytes {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_size", "invalid expected upload size")
		return
	}
	target := filepath.Join(h.localDir, objectKey)
	tmp := target + ".part"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "io_error", "cannot write blob")
		return
	}
	written, err := io.Copy(f, io.LimitReader(r.Body, expectedSize+1))
	_ = f.Close()
	if err != nil || written != expectedSize {
		_ = os.Remove(tmp)
		httputil.WriteError(w, http.StatusBadRequest, "upload_size_mismatch", "encrypted payload size does not match upload ticket")
		return
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		httputil.WriteError(w, http.StatusInternalServerError, "io_error", "commit failed")
		return
	}
	tag, err := h.pool.Exec(r.Context(), `
		UPDATE attachments SET uploaded_at = now()
		WHERE object_key = $1 AND uploaded_at IS NULL
	`, objectKey)
	if err != nil || tag.RowsAffected() == 0 {
		_ = os.Remove(target)
		httputil.WriteError(w, http.StatusConflict, "already_uploaded", "upload ticket already committed")
		return
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "size_bytes": written})
}

func (h *Handler) GetBlobLocal(w http.ResponseWriter, r *http.Request) {
	objectKey := chi.URLParam(r, "objectKey")
	if err := validateObjectKey(objectKey); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_key", err.Error())
		return
	}
	if !h.verifySig("GET", objectKey, r.URL.Query().Get("exp"), r.URL.Query().Get("sig")) {
		httputil.WriteError(w, http.StatusForbidden, "invalid_signature", "download URL expired or invalid")
		return
	}
	target := filepath.Join(h.localDir, objectKey)
	f, err := os.Open(target)
	if err != nil {
		httputil.WriteError(w, http.StatusNotFound, "not_found", "blob not found")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, max-age=300")
	http.ServeContent(w, r, objectKey, time.Time{}, f)
}

func validateObjectKey(k string) error {
	if !strings.HasSuffix(k, ".enc") || strings.Contains(k, "..") || strings.ContainsAny(k, "/\\") {
		return errors.New("invalid object key")
	}
	base := strings.TrimSuffix(k, ".enc")
	if _, err := uuid.Parse(base); err != nil {
		return errors.New("object key must be a UUID")
	}
	return nil
}
