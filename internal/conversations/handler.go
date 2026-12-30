package conversations

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stillapp/still/backend/internal/auth"
	"github.com/stillapp/still/backend/internal/httputil"
	"github.com/stillapp/still/backend/internal/ratelimit"
)

var ValidThemes = map[string]bool{
	"classic": true, "ocean": true, "berry": true, "sunset": true, "love": true,
	"lofi": true, "tiedye": true, "candy": true, "citrus": true, "meadow": true,
	"midnight": true, "matcha": true, "peach": true, "cherry": true, "galaxy": true,
	"monochrome": true, "aurora": true, "lavender": true, "earth": true, "prism": true,
}

type Handler struct {
	pool    *pgxpool.Pool
	limiter *ratelimit.Limiter
}

func NewHandler(pool *pgxpool.Pool) *Handler {
	return &Handler{pool: pool}
}

func (h *Handler) SetLimiter(l *ratelimit.Limiter) {
	h.limiter = l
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
		httputil.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many requests, slow down")
		return false
	}
	return true
}

type MemberDTO struct {
	UserID       string `json:"user_id"`
	Username     string `json:"username"`
	DisplayName  string `json:"display_name"`
	AvatarKey    string `json:"avatar_key,omitempty"`
	Role         int    `json:"role"`
	Nickname     string `json:"nickname,omitempty"`
	LastReadSeq  int64  `json:"last_read_seq"`
	LastDelivSeq int64  `json:"last_deliv_seq"`
}

type ConversationDTO struct {
	ID          string      `json:"id"`
	Kind        int         `json:"kind"`
	Title       string      `json:"title,omitempty"`
	AvatarKey   string      `json:"avatar_key,omitempty"`
	ThemeID     string      `json:"theme_id"`
	LatestSeq   int64       `json:"latest_seq"`
	LastReadSeq int64       `json:"last_read_seq"`
	UnreadCount int64       `json:"unread_count"`
	MutedUntil  int64       `json:"muted_until_ms,omitempty"`
	UpdatedAtMs int64       `json:"updated_at_ms"`
	Members     []MemberDTO `json:"members"`
}

func DMPairKey(a, b string) string {
	pair := []string{a, b}
	sort.Strings(pair)
	return pair[0] + ":" + pair[1]
}

func (h *Handler) CreateDM(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	if !h.checkLimit(w, r, "create_dm", claims.Subject, 20, time.Minute) {
		return
	}
	var req struct {
		PeerUserID string `json:"peer_user_id"`
	}
	if err := httputil.DecodeJSON(w, r, 4<<10, &req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_json", "invalid request")
		return
	}
	if _, err := uuid.Parse(req.PeerUserID); err != nil || req.PeerUserID == claims.Subject {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_peer", "invalid peer_user_id")
		return
	}
	var blocked bool
	_ = h.pool.QueryRow(r.Context(), `
		SELECT EXISTS(
			SELECT 1 FROM friendships
			WHERE status = 3 AND ((requester_id = $1 AND addressee_id = $2) OR (requester_id = $2 AND addressee_id = $1))
		)
	`, claims.Subject, req.PeerUserID).Scan(&blocked)
	if blocked {
		httputil.WriteError(w, http.StatusForbidden, "blocked", "messaging is blocked between these users")
		return
	}

	pairKey := DMPairKey(claims.Subject, req.PeerUserID)
	tx, err := h.pool.Begin(r.Context())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "db unavailable")
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()
	var convID string
	err = tx.QueryRow(r.Context(), `
		INSERT INTO conversations (kind, dm_pair_key, theme_id, created_by)
		VALUES (1, $1, 'classic', $2)
		ON CONFLICT (dm_pair_key) DO UPDATE SET updated_at = conversations.updated_at
		RETURNING id
	`, pairKey, claims.Subject).Scan(&convID)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to create DM")
		return
	}
	// Always ensure both members are present (fixes P1-5 where leaving/deleting a DM left a broken row).
	if _, err := tx.Exec(r.Context(), `
		INSERT INTO conversation_members (conversation_id, user_id, role)
		VALUES ($1, $2, 1), ($1, $3, 1)
		ON CONFLICT DO NOTHING
	`, convID, claims.Subject, req.PeerUserID); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to restore DM membership")
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "commit failed")
		return
	}

	dto, err := h.loadConversation(r.Context(), convID, claims.Subject)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to fetch DM")
		return
	}
	httputil.WriteJSON(w, http.StatusOK, dto)
}

func (h *Handler) CreateGroup(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	if !h.checkLimit(w, r, "create_group", claims.Subject, 10, time.Minute) {
		return
	}
	var req struct {
		Title     string   `json:"title"`
		MemberIDs []string `json:"member_ids"`
		ThemeID   string   `json:"theme_id"`
	}
	if err := httputil.DecodeJSON(w, r, 16<<10, &req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_json", "invalid request")
		return
	}
	title := strings.TrimSpace(req.Title)
	if title == "" || len(title) > 64 {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_title", "group title must be 1-64 characters")
		return
	}
	if len(req.MemberIDs) == 0 || len(req.MemberIDs) > 64 {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_members", "groups support 1-64 invited members")
		return
	}
	themeID := req.ThemeID
	if !ValidThemes[themeID] {
		themeID = "classic"
	}

	tx, err := h.pool.Begin(r.Context())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "db unavailable")
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()
	var convID string
	err = tx.QueryRow(r.Context(), `
		INSERT INTO conversations (kind, title, theme_id, created_by)
		VALUES (2, $1, $2, $3) RETURNING id
	`, title, themeID, claims.Subject).Scan(&convID)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to create group")
		return
	}
	_, _ = tx.Exec(r.Context(), `INSERT INTO conversation_members (conversation_id, user_id, role) VALUES ($1, $2, 1)`, convID, claims.Subject)
	for _, mid := range req.MemberIDs {
		if mid == claims.Subject {
			continue
		}
		if _, err := uuid.Parse(mid); err != nil {
			continue
		}
		_, _ = tx.Exec(r.Context(), `
			INSERT INTO conversation_members (conversation_id, user_id, role)
			VALUES ($1, $2, 0) ON CONFLICT DO NOTHING
		`, convID, mid)
	}
	if err := tx.Commit(r.Context()); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "commit failed")
		return
	}
	dto, err := h.loadConversation(r.Context(), convID, claims.Subject)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "load failed")
		return
	}
	httputil.WriteJSON(w, http.StatusCreated, dto)
}

func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	rows, err := h.pool.Query(r.Context(), `
		SELECT c.id FROM conversations c
		JOIN conversation_members cm ON cm.conversation_id = c.id
		WHERE cm.user_id = $1
		ORDER BY c.updated_at DESC
		LIMIT 100
	`, claims.Subject)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to list conversations")
		return
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()

	list := make([]ConversationDTO, 0, len(ids))
	for _, id := range ids {
		if dto, err := h.loadConversation(r.Context(), id, claims.Subject); err == nil {
			list = append(list, dto)
		}
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]any{"conversations": list})
}

func (h *Handler) UpdateTheme(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	convID := chi.URLParam(r, "id")
	var req struct {
		ThemeID string `json:"theme_id"`
	}
	if err := httputil.DecodeJSON(w, r, 4<<10, &req); err != nil || !ValidThemes[req.ThemeID] {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_theme", "unknown theme id")
		return
	}
	if !h.isMember(r.Context(), convID, claims.Subject) {
		httputil.WriteError(w, http.StatusForbidden, "forbidden", "not a member")
		return
	}
	_, _ = h.pool.Exec(r.Context(), `UPDATE conversations SET theme_id = $2, updated_at = now() WHERE id = $1`, convID, req.ThemeID)
	httputil.WriteJSON(w, http.StatusOK, map[string]string{"theme_id": req.ThemeID})
}

func (h *Handler) UpdateMute(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	convID := chi.URLParam(r, "id")
	var req struct {
		MutedUntilMs int64 `json:"muted_until_ms"`
	}
	if err := httputil.DecodeJSON(w, r, 4<<10, &req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_json", "invalid request")
		return
	}
	var until *time.Time
	if req.MutedUntilMs > 0 {
		t := time.UnixMilli(req.MutedUntilMs)
		until = &t
	}
	_, _ = h.pool.Exec(r.Context(), `UPDATE conversation_members SET muted_until = $3 WHERE conversation_id = $1 AND user_id = $2`, convID, claims.Subject, until)
	httputil.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *Handler) AddMember(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	convID := chi.URLParam(r, "id")
	if !h.isGroupAdmin(r.Context(), convID, claims.Subject) {
		httputil.WriteError(w, http.StatusForbidden, "forbidden", "group admin required")
		return
	}
	var req struct {
		UserID string `json:"user_id"`
	}
	if err := httputil.DecodeJSON(w, r, 4<<10, &req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_json", "invalid request")
		return
	}
	if _, err := uuid.Parse(req.UserID); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_user", "invalid user id")
		return
	}
	_, err := h.pool.Exec(r.Context(), `
		INSERT INTO conversation_members (conversation_id, user_id, role)
		VALUES ($1, $2, 0) ON CONFLICT DO NOTHING
	`, convID, req.UserID)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "add member failed")
		return
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *Handler) RemoveMember(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	convID := chi.URLParam(r, "id")
	targetID := chi.URLParam(r, "userId")
	if targetID != claims.Subject && !h.isGroupAdmin(r.Context(), convID, claims.Subject) {
		httputil.WriteError(w, http.StatusForbidden, "forbidden", "admin required to remove other members")
		return
	}
	_, _ = h.pool.Exec(r.Context(), `DELETE FROM conversation_members WHERE conversation_id = $1 AND user_id = $2`, convID, targetID)
	httputil.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ListDevices returns all active (non-revoked) device IDs across every member of a conversation
// so senders fan out CiphertextEnvelopes to every recipient device (fixes blank cross-device bubbles).
func (h *Handler) ListDevices(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	convID := chi.URLParam(r, "id")
	if !h.isMember(r.Context(), convID, claims.Subject) {
		httputil.WriteError(w, http.StatusForbidden, "forbidden", "not a member")
		return
	}
	rows, err := h.pool.Query(r.Context(), `
		SELECT d.id, d.user_id
		FROM devices d
		JOIN conversation_members cm ON cm.user_id = d.user_id
		WHERE cm.conversation_id = $1 AND d.revoked_at IS NULL
	`, convID)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to list conversation devices")
		return
	}
	defer rows.Close()
	type devDTO struct {
		DeviceID string `json:"device_id"`
		UserID   string `json:"user_id"`
	}
	devices := make([]devDTO, 0)
	for rows.Next() {
		var d devDTO
		if err := rows.Scan(&d.DeviceID, &d.UserID); err == nil {
			devices = append(devices, d)
		}
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]any{"devices": devices})
}

func (h *Handler) isMember(ctx context.Context, convID, userID string) bool {
	var ok bool
	_ = h.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM conversation_members WHERE conversation_id = $1 AND user_id = $2)`, convID, userID).Scan(&ok)
	return ok
}

func (h *Handler) isGroupAdmin(ctx context.Context, convID, userID string) bool {
	var ok bool
	_ = h.pool.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM conversation_members cm
			JOIN conversations c ON c.id = cm.conversation_id
			WHERE cm.conversation_id = $1 AND cm.user_id = $2 AND c.kind = 2 AND cm.role = 1
		)
	`, convID, userID).Scan(&ok)
	return ok
}

func (h *Handler) loadConversation(ctx context.Context, convID, viewerID string) (ConversationDTO, error) {
	var dto ConversationDTO
	var updated time.Time
	var muted *time.Time
	err := h.pool.QueryRow(ctx, `
		SELECT c.id, c.kind, COALESCE(c.title, ''), COALESCE(c.avatar_key, ''), c.theme_id, c.next_seq, c.updated_at,
		       cm.last_read_seq, cm.muted_until
		FROM conversations c
		JOIN conversation_members cm ON cm.conversation_id = c.id AND cm.user_id = $2
		WHERE c.id = $1
	`, convID, viewerID).Scan(&dto.ID, &dto.Kind, &dto.Title, &dto.AvatarKey, &dto.ThemeID, &dto.LatestSeq, &updated, &dto.LastReadSeq, &muted)
	if err != nil {
		return dto, fmt.Errorf("load conversation: %w", err)
	}
	dto.UpdatedAtMs = updated.UnixMilli()
	if muted != nil {
		dto.MutedUntil = muted.UnixMilli()
	}
	if dto.LatestSeq > dto.LastReadSeq {
		dto.UnreadCount = dto.LatestSeq - dto.LastReadSeq
	}

	rows, err := h.pool.Query(ctx, `
		SELECT u.id, u.username, u.display_name, COALESCE(u.avatar_key, ''), cm.role, COALESCE(cm.nickname, ''), cm.last_read_seq, cm.last_deliv_seq
		FROM conversation_members cm
		JOIN users u ON u.id = cm.user_id
		WHERE cm.conversation_id = $1
		ORDER BY cm.joined_at ASC
	`, convID)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var m MemberDTO
			if err := rows.Scan(&m.UserID, &m.Username, &m.DisplayName, &m.AvatarKey, &m.Role, &m.Nickname, &m.LastReadSeq, &m.LastDelivSeq); err == nil {
				dto.Members = append(dto.Members, m)
			}
		}
	}
	return dto, nil
}
