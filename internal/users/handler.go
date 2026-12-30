package users

import (
	"net/http"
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
	pool       *pgxpool.Pool
	limiter    *ratelimit.Limiter
	revoker    auth.SessionRevoker
	blobPurger func(objectKey string)
}

func NewHandler(pool *pgxpool.Pool, limiter *ratelimit.Limiter) *Handler {
	return &Handler{pool: pool, limiter: limiter}
}

func (h *Handler) SetRevoker(r auth.SessionRevoker) {
	h.revoker = r
}

func (h *Handler) SetBlobPurger(fn func(objectKey string)) {
	h.blobPurger = fn
}

type PublicProfile struct {
	ID             string `json:"id"`
	Username       string `json:"username"`
	DisplayName    string `json:"display_name"`
	Bio            string `json:"bio"`
	AvatarKey      string `json:"avatar_key,omitempty"`
	StatusText     string `json:"status_text"`
	IsPrivate      bool   `json:"is_private"`
	ShowLastSeen   bool   `json:"show_last_seen"`
	LastSeenMs     int64  `json:"last_seen_ms,omitempty"`
	RelationStatus string `json:"relation_status,omitempty"` // none | pending_out | pending_in | friend | blocked
}

func (h *Handler) GetMe(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	var u auth.UserDTO
	var reelsFree time.Time
	err := h.pool.QueryRow(r.Context(), `
		SELECT id, email, username, display_name, bio, COALESCE(avatar_key, ''), status_text,
		       totp_enabled, is_private, show_read_rcpts, show_typing, show_last_seen, reels_free_since
		FROM users WHERE id = $1
	`, claims.Subject).Scan(
		&u.ID, &u.Email, &u.Username, &u.DisplayName, &u.Bio, &u.AvatarKey, &u.StatusText,
		&u.TOTPEnabled, &u.IsPrivate, &u.ShowReadRcpts, &u.ShowTyping, &u.ShowLastSeen, &reelsFree,
	)
	if err != nil {
		httputil.WriteError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	u.ReelsFreeSince = reelsFree.UnixMilli()
	httputil.WriteJSON(w, http.StatusOK, u)
}

func (h *Handler) UpdateMe(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	var req struct {
		DisplayName   *string `json:"display_name"`
		Bio           *string `json:"bio"`
		StatusText    *string `json:"status_text"`
		AvatarKey     *string `json:"avatar_key"`
		IsPrivate     *bool   `json:"is_private"`
		ShowReadRcpts *bool   `json:"show_read_rcpts"`
		ShowTyping    *bool   `json:"show_typing"`
		ShowLastSeen  *bool   `json:"show_last_seen"`
	}
	if err := httputil.DecodeJSON(w, r, 16<<10, &req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_json", "invalid request body")
		return
	}
	if req.DisplayName != nil {
		d := strings.TrimSpace(*req.DisplayName)
		if d == "" || len(d) > 64 {
			httputil.WriteError(w, http.StatusBadRequest, "invalid_display_name", "display name must be 1-64 characters")
			return
		}
		req.DisplayName = &d
	}
	if req.Bio != nil && len(*req.Bio) > 240 {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_bio", "bio must be <= 240 characters")
		return
	}
	if req.StatusText != nil && len(*req.StatusText) > 80 {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_status", "status must be <= 80 characters")
		return
	}

	var u auth.UserDTO
	var reelsFree time.Time
	err := h.pool.QueryRow(r.Context(), `
		UPDATE users SET
			display_name    = COALESCE($2, display_name),
			bio             = COALESCE($3, bio),
			status_text     = COALESCE($4, status_text),
			avatar_key      = COALESCE($5, avatar_key),
			is_private      = COALESCE($6, is_private),
			show_read_rcpts = COALESCE($7, show_read_rcpts),
			show_typing     = COALESCE($8, show_typing),
			show_last_seen  = COALESCE($9, show_last_seen),
			updated_at      = now()
		WHERE id = $1
		RETURNING id, email, username, display_name, bio, COALESCE(avatar_key, ''), status_text,
		          totp_enabled, is_private, show_read_rcpts, show_typing, show_last_seen, reels_free_since
	`, claims.Subject, req.DisplayName, req.Bio, req.StatusText, req.AvatarKey,
		req.IsPrivate, req.ShowReadRcpts, req.ShowTyping, req.ShowLastSeen).Scan(
		&u.ID, &u.Email, &u.Username, &u.DisplayName, &u.Bio, &u.AvatarKey, &u.StatusText,
		&u.TOTPEnabled, &u.IsPrivate, &u.ShowReadRcpts, &u.ShowTyping, &u.ShowLastSeen, &reelsFree,
	)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to update profile")
		return
	}
	u.ReelsFreeSince = reelsFree.UnixMilli()
	httputil.WriteJSON(w, http.StatusOK, u)
}

// DeleteMe permanently deletes the authenticated user after password re-authentication,
// purges owned encrypted blobs, and disconnects all active sessions across nodes (SEC-05).
func (h *Handler) DeleteMe(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	if h.limiter != nil {
		ok, err := h.limiter.Allow(r.Context(), "delete_me", claims.Subject, 5, time.Hour)
		if err != nil {
			httputil.WriteError(w, http.StatusServiceUnavailable, "rate_limit_unavailable", "temporary server error")
			return
		}
		if !ok {
			httputil.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many deletion attempts")
			return
		}
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := httputil.DecodeJSON(w, r, 4<<10, &req); err != nil || strings.TrimSpace(req.Password) == "" {
		httputil.WriteError(w, http.StatusBadRequest, "password_required", "current password is required to delete your account")
		return
	}
	var pwHash string
	if err := h.pool.QueryRow(r.Context(), `SELECT password_hash FROM users WHERE id = $1`, claims.Subject).Scan(&pwHash); err != nil {
		httputil.WriteError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if matched, err := auth.VerifyPassword(req.Password, pwHash); err != nil || !matched {
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_password", "password is incorrect")
		return
	}

	// Collect owned attachment blob keys before cascading deletes remove DB rows.
	var blobKeys []string
	if rows, err := h.pool.Query(r.Context(), `SELECT object_key FROM attachments WHERE owner_id = $1`, claims.Subject); err == nil {
		for rows.Next() {
			var k string
			if rows.Scan(&k) == nil {
				blobKeys = append(blobKeys, k)
			}
		}
		rows.Close()
	}

	if _, err := h.pool.Exec(r.Context(), `DELETE FROM users WHERE id = $1`, claims.Subject); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to delete account")
		return
	}
	if h.blobPurger != nil {
		for _, k := range blobKeys {
			h.blobPurger(k)
		}
	}
	if h.revoker != nil {
		h.revoker.DisconnectUser(claims.Subject)
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

var validReportCategories = map[string]bool{
	"spam": true, "harassment": true, "hate": true, "impersonation": true,
	"csam": true, "malware": true, "other": true,
}

// CreateReport records a user-submitted safety/abuse report with optional voluntary context.
// The server never scans or decrypts E2EE messages automatically.
func (h *Handler) CreateReport(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	if h.limiter != nil {
		ok, err := h.limiter.Allow(r.Context(), "report", claims.Subject, 10, time.Hour)
		if err != nil {
			httputil.WriteError(w, http.StatusServiceUnavailable, "rate_limit_unavailable", "temporary server error")
			return
		}
		if !ok {
			httputil.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many reports submitted")
			return
		}
	}
	var req struct {
		ReportedUserID   string `json:"reported_user_id"`
		ConversationID   string `json:"conversation_id"`
		MessageID        string `json:"message_id"`
		Category         string `json:"category"`
		Note             string `json:"note"`
		VoluntaryContext string `json:"voluntary_context"`
	}
	if err := httputil.DecodeJSON(w, r, 16<<10, &req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_json", "invalid report payload")
		return
	}
	cat := strings.ToLower(strings.TrimSpace(req.Category))
	if !validReportCategories[cat] {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_category", "unknown report category")
		return
	}
	var reportedUser, convID, msgID *string
	if strings.TrimSpace(req.ReportedUserID) != "" {
		if _, err := uuid.Parse(req.ReportedUserID); err != nil {
			httputil.WriteError(w, http.StatusBadRequest, "invalid_user", "invalid reported_user_id")
			return
		}
		s := req.ReportedUserID
		reportedUser = &s
	}
	if strings.TrimSpace(req.ConversationID) != "" {
		if _, err := uuid.Parse(req.ConversationID); err != nil {
			httputil.WriteError(w, http.StatusBadRequest, "invalid_conversation", "invalid conversation_id")
			return
		}
		s := req.ConversationID
		convID = &s
	}
	if strings.TrimSpace(req.MessageID) != "" {
		if _, err := uuid.Parse(req.MessageID); err != nil {
			httputil.WriteError(w, http.StatusBadRequest, "invalid_message", "invalid message_id")
			return
		}
		s := req.MessageID
		msgID = &s
	}
	if reportedUser == nil && convID == nil && msgID == nil {
		httputil.WriteError(w, http.StatusBadRequest, "missing_target", "specify a user, conversation, or message to report")
		return
	}
	note := strings.TrimSpace(req.Note)
	if len(note) > 1000 {
		note = note[:1000]
	}
	volCtx := strings.TrimSpace(req.VoluntaryContext)
	if len(volCtx) > 2000 {
		volCtx = volCtx[:2000]
	}
	var reportID string
	if err := h.pool.QueryRow(r.Context(), `
		INSERT INTO abuse_reports (reporter_id, reported_user_id, conversation_id, message_id, category, note, voluntary_context)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id
	`, claims.Subject, reportedUser, convID, msgID, cat, note, volCtx).Scan(&reportID); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to save report")
		return
	}
	httputil.WriteJSON(w, http.StatusCreated, map[string]any{"report_id": reportID, "status": "open"})
}

func (h *Handler) Search(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	if h.limiter != nil {
		ok, err := h.limiter.Allow(r.Context(), "search", claims.Subject, 30, time.Minute)
		if err != nil {
			httputil.WriteError(w, http.StatusServiceUnavailable, "rate_limit_unavailable", "temporary server error")
			return
		}
		if !ok {
			httputil.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many searches")
			return
		}
	}
	q := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(r.URL.Query().Get("q")), "@"))
	if len(q) < 2 {
		httputil.WriteJSON(w, http.StatusOK, map[string]any{"users": []PublicProfile{}})
		return
	}
	pattern := q + "%"
	rows, err := h.pool.Query(r.Context(), `
		SELECT u.id, u.username, u.display_name, u.bio, COALESCE(u.avatar_key, ''), u.status_text, u.is_private, u.show_last_seen, u.last_seen_at,
		       COALESCE((
		         SELECT CASE
		           WHEN f.status = 3 THEN 'blocked'
		           WHEN f.status = 2 THEN 'friend'
		           WHEN f.requester_id = $1 THEN 'pending_out'
		           ELSE 'pending_in'
		         END
		         FROM friendships f
		         WHERE (f.requester_id = $1 AND f.addressee_id = u.id)
		            OR (f.requester_id = u.id AND f.addressee_id = $1)
		         LIMIT 1
		       ), 'none') AS rel
		FROM users u
		WHERE u.id <> $1
		  AND lower(u.username) LIKE $2
		  AND NOT EXISTS (
		    SELECT 1 FROM friendships fb
		    WHERE fb.status = 3 AND fb.requester_id = u.id AND fb.addressee_id = $1
		  )
		ORDER BY u.username ASC
		LIMIT 25
	`, claims.Subject, pattern)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "search failed")
		return
	}
	defer rows.Close()
	results := make([]PublicProfile, 0)
	for rows.Next() {
		var p PublicProfile
		var lastSeen *time.Time
		if err := rows.Scan(&p.ID, &p.Username, &p.DisplayName, &p.Bio, &p.AvatarKey, &p.StatusText, &p.IsPrivate, &p.ShowLastSeen, &lastSeen, &p.RelationStatus); err != nil {
			continue
		}
		if p.ShowLastSeen && lastSeen != nil {
			p.LastSeenMs = lastSeen.UnixMilli()
		}
		results = append(results, p)
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]any{"users": results})
}

func (h *Handler) GetUserProfile(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	targetID := chi.URLParam(r, "userId")
	if _, err := uuid.Parse(targetID); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_user", "invalid user id")
		return
	}
	var p PublicProfile
	var lastSeen *time.Time
	err := h.pool.QueryRow(r.Context(), `
		SELECT u.id, u.username, u.display_name, u.bio, COALESCE(u.avatar_key, ''), u.status_text,
		       u.is_private, u.show_last_seen, u.last_seen_at,
		       COALESCE((
		         SELECT CASE
		           WHEN f.status = 3 THEN 'blocked'
		           WHEN f.status = 2 THEN 'friend'
		           WHEN f.requester_id = $1 THEN 'pending_out'
		           ELSE 'pending_in'
		         END
		         FROM friendships f
		         WHERE (f.requester_id = $1 AND f.addressee_id = u.id)
		            OR (f.requester_id = u.id AND f.addressee_id = $1)
		         LIMIT 1
		       ), 'none') AS rel
		FROM users u
		WHERE u.id = $2
		  AND NOT EXISTS (
		    SELECT 1 FROM friendships fb
		    WHERE fb.status = 3 AND fb.requester_id = u.id AND fb.addressee_id = $1
		  )
	`, claims.Subject, targetID).Scan(
		&p.ID, &p.Username, &p.DisplayName, &p.Bio, &p.AvatarKey, &p.StatusText,
		&p.IsPrivate, &p.ShowLastSeen, &lastSeen, &p.RelationStatus,
	)
	if err != nil {
		httputil.WriteError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if p.ShowLastSeen && lastSeen != nil {
		p.LastSeenMs = lastSeen.UnixMilli()
	}
	httputil.WriteJSON(w, http.StatusOK, p)
}

func (h *Handler) SendFriendRequest(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	if h.limiter != nil {
		ok, err := h.limiter.Allow(r.Context(), "friend_req", claims.Subject, 20, time.Minute)
		if err != nil {
			httputil.WriteError(w, http.StatusServiceUnavailable, "rate_limit_unavailable", "temporary server error")
			return
		}
		if !ok {
			httputil.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many friend requests")
			return
		}
	}
	targetID := chi.URLParam(r, "userId")
	if _, err := uuid.Parse(targetID); err != nil || targetID == claims.Subject {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_user", "invalid target user")
		return
	}
	var blocked bool
	_ = h.pool.QueryRow(r.Context(), `
		SELECT EXISTS(
			SELECT 1 FROM friendships
			WHERE status = 3 AND ((requester_id = $1 AND addressee_id = $2) OR (requester_id = $2 AND addressee_id = $1))
		)
	`, claims.Subject, targetID).Scan(&blocked)
	if blocked {
		httputil.WriteError(w, http.StatusForbidden, "blocked", "cannot send request to this user")
		return
	}

	var isPrivate bool
	if err := h.pool.QueryRow(r.Context(), `SELECT is_private FROM users WHERE id = $1`, targetID).Scan(&isPrivate); err != nil {
		httputil.WriteError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	// If reverse pending request already exists, accept it immediately.
	tag, _ := h.pool.Exec(r.Context(), `
		UPDATE friendships SET status = 2, updated_at = now()
		WHERE requester_id = $1 AND addressee_id = $2 AND status = 1
	`, targetID, claims.Subject)
	if tag.RowsAffected() == 1 {
		httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "accepted"})
		return
	}

	newStatus := 1 // pending
	if !isPrivate {
		newStatus = 2 // auto-accept for public profiles
	}
	_, err := h.pool.Exec(r.Context(), `
		INSERT INTO friendships (requester_id, addressee_id, status)
		VALUES ($1, $2, $3)
		ON CONFLICT (requester_id, addressee_id) DO NOTHING
	`, claims.Subject, targetID, newStatus)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to create request")
		return
	}
	label := "pending"
	if newStatus == 2 {
		label = "accepted"
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": label})
}

func (h *Handler) AcceptFriendRequest(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	requesterID := chi.URLParam(r, "userId")
	tag, err := h.pool.Exec(r.Context(), `
		UPDATE friendships SET status = 2, updated_at = now()
		WHERE requester_id = $1 AND addressee_id = $2 AND status = 1
	`, requesterID, claims.Subject)
	if err != nil || tag.RowsAffected() == 0 {
		httputil.WriteError(w, http.StatusNotFound, "not_found", "pending request not found")
		return
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "accepted"})
}

func (h *Handler) RemoveOrDeclineFriend(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	otherID := chi.URLParam(r, "userId")
	_, _ = h.pool.Exec(r.Context(), `
		DELETE FROM friendships
		WHERE status IN (1, 2) AND ((requester_id = $1 AND addressee_id = $2) OR (requester_id = $2 AND addressee_id = $1))
	`, claims.Subject, otherID)
	httputil.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *Handler) BlockUser(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	targetID := chi.URLParam(r, "userId")
	if _, err := uuid.Parse(targetID); err != nil || targetID == claims.Subject {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_user", "invalid target user")
		return
	}
	tx, err := h.pool.Begin(r.Context())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "db unavailable")
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()
	_, _ = tx.Exec(r.Context(), `DELETE FROM friendships WHERE requester_id = $2 AND addressee_id = $1`, claims.Subject, targetID)
	_, err = tx.Exec(r.Context(), `
		INSERT INTO friendships (requester_id, addressee_id, status)
		VALUES ($1, $2, 3)
		ON CONFLICT (requester_id, addressee_id) DO UPDATE SET status = 3, updated_at = now()
	`, claims.Subject, targetID)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "block failed")
		return
	}
	_ = tx.Commit(r.Context())
	httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "blocked"})
}

func (h *Handler) UnblockUser(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	targetID := chi.URLParam(r, "userId")
	_, _ = h.pool.Exec(r.Context(), `DELETE FROM friendships WHERE requester_id = $1 AND addressee_id = $2 AND status = 3`, claims.Subject, targetID)
	httputil.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *Handler) ListFriends(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	rows, err := h.pool.Query(r.Context(), `
		SELECT u.id, u.username, u.display_name, u.bio, COALESCE(u.avatar_key, ''), u.status_text,
		       u.is_private, u.show_last_seen, u.last_seen_at,
		       CASE
		         WHEN f.status = 3 THEN 'blocked'
		         WHEN f.status = 2 THEN 'friend'
		         WHEN f.requester_id = $1 THEN 'pending_out'
		         ELSE 'pending_in'
		       END AS rel
		FROM friendships f
		JOIN users u ON u.id = CASE WHEN f.requester_id = $1 THEN f.addressee_id ELSE f.requester_id END
		WHERE (f.requester_id = $1 OR f.addressee_id = $1)
		  AND NOT (f.status = 3 AND f.addressee_id = $1)
		ORDER BY u.display_name ASC
	`, claims.Subject)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to list friends")
		return
	}
	defer rows.Close()
	friends := make([]PublicProfile, 0)
	incoming := make([]PublicProfile, 0)
	outgoing := make([]PublicProfile, 0)
	blocked := make([]PublicProfile, 0)
	for rows.Next() {
		var p PublicProfile
		var lastSeen *time.Time
		if err := rows.Scan(&p.ID, &p.Username, &p.DisplayName, &p.Bio, &p.AvatarKey, &p.StatusText, &p.IsPrivate, &p.ShowLastSeen, &lastSeen, &p.RelationStatus); err != nil {
			continue
		}
		if p.ShowLastSeen && lastSeen != nil {
			p.LastSeenMs = lastSeen.UnixMilli()
		}
		switch p.RelationStatus {
		case "friend":
			friends = append(friends, p)
		case "pending_in":
			incoming = append(incoming, p)
		case "pending_out":
			outgoing = append(outgoing, p)
		case "blocked":
			blocked = append(blocked, p)
		}
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"friends":  friends,
		"incoming": incoming,
		"outgoing": outgoing,
		"blocked":  blocked,
	})
}
