package messages

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	stillv1 "github.com/stillapp/still/backend/gen/still/v1"
	"github.com/stillapp/still/backend/internal/auth"
	"github.com/stillapp/still/backend/internal/httputil"
)

var (
	ErrForbidden        = errors.New("not a conversation member")
	ErrNotFound         = errors.New("message not found")
	ErrUnauthorizedDev  = errors.New("recipient device is not a member of this conversation")
	ErrNoValidEnvelopes = errors.New("at least one active recipient device envelope is required")
)

type Service struct {
	pool *pgxpool.Pool
}

func NewService(pool *pgxpool.Pool) *Service {
	return &Service{pool: pool}
}

type PersistedMessage struct {
	ServerMsgID  string
	Seq          uint64
	CreatedAtMs  int64
	Deduplicated bool
	Members      []string
}

// deviceState tracks membership and revocation state for envelope validation.
type deviceState struct {
	isMember bool
	revoked  bool
}

// filterAuthorizedEnvelopes rejects any envelope targeting a device owned by a non-member,
// skips already-revoked member devices to tolerate logout races, and returns active accepted envelopes.
func filterAuthorizedEnvelopes(envelopes []*stillv1.CiphertextEnvelope, memberDevices map[string]deviceState) ([]*stillv1.CiphertextEnvelope, error) {
	accepted := make([]*stillv1.CiphertextEnvelope, 0, len(envelopes))
	for _, env := range envelopes {
		if _, err := uuid.Parse(env.RecipientDeviceId); err != nil {
			return nil, fmt.Errorf("invalid recipient_device_id")
		}
		if len(env.Ciphertext) == 0 || len(env.Ciphertext) > (256<<10) {
			return nil, fmt.Errorf("invalid ciphertext size")
		}
		st, exists := memberDevices[env.RecipientDeviceId]
		if !exists || !st.isMember {
			return nil, ErrUnauthorizedDev
		}
		if st.revoked {
			continue
		}
		accepted = append(accepted, env)
	}
	if len(accepted) == 0 {
		return nil, ErrNoValidEnvelopes
	}
	return accepted, nil
}

func (s *Service) loadMemberDeviceStatesTx(ctx context.Context, tx pgx.Tx, convID string) (map[string]deviceState, error) {
	rows, err := tx.Query(ctx, `
		SELECT d.id, (d.revoked_at IS NOT NULL)
		FROM devices d
		JOIN conversation_members cm ON cm.user_id = d.user_id
		WHERE cm.conversation_id = $1
	`, convID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]deviceState)
	for rows.Next() {
		var id string
		var revoked bool
		if err := rows.Scan(&id, &revoked); err == nil {
			out[id] = deviceState{isMember: true, revoked: revoked}
		}
	}
	return out, rows.Err()
}

func (s *Service) IsMember(ctx context.Context, convID, userID string) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS(SELECT 1 FROM conversation_members WHERE conversation_id = $1 AND user_id = $2)
	`, convID, userID).Scan(&ok)
	return ok, err
}

func (s *Service) MemberIDs(ctx context.Context, convID string) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT user_id FROM conversation_members WHERE conversation_id = $1`, convID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err == nil {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// Persist inserts an E2EE message atomically with monotonic per-conversation seq and client_msg_id idempotency.
func (s *Service) Persist(ctx context.Context, senderID, senderDeviceID string, req *stillv1.SendMessageReq) (PersistedMessage, error) {
	var out PersistedMessage
	if _, err := uuid.Parse(req.ConversationId); err != nil {
		return out, fmt.Errorf("invalid conversation_id")
	}
	if _, err := uuid.Parse(req.ClientMsgId); err != nil {
		return out, fmt.Errorf("invalid client_msg_id")
	}
	ok, err := s.IsMember(ctx, req.ConversationId, senderID)
	if err != nil || !ok {
		return out, ErrForbidden
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Idempotency fast path: already persisted from this device?
	var existingID string
	var existingSeq int64
	var existingCreated time.Time
	err = tx.QueryRow(ctx, `
		SELECT id, seq, created_at FROM messages
		WHERE sender_device = $1 AND client_msg_id = $2
	`, senderDeviceID, req.ClientMsgId).Scan(&existingID, &existingSeq, &existingCreated)
	if err == nil {
		members, _ := s.MemberIDs(ctx, req.ConversationId)
		return PersistedMessage{
			ServerMsgID:  existingID,
			Seq:          uint64(existingSeq),
			CreatedAtMs:  existingCreated.UnixMilli(),
			Deduplicated: true,
			Members:      members,
		}, nil
	}

	// Validate every recipient_device_id belongs to a member of this conversation (SEC-06).
	memberDevices, err := s.loadMemberDeviceStatesTx(ctx, tx, req.ConversationId)
	if err != nil {
		return out, err
	}
	validEnvs, err := filterAuthorizedEnvelopes(req.Envelopes, memberDevices)
	if err != nil {
		return out, err
	}

	var replyTo *string
	if req.ReplyToMsgId != "" {
		if _, err := uuid.Parse(req.ReplyToMsgId); err != nil {
			return out, fmt.Errorf("invalid reply_to_msg_id")
		}
		var replyExists bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS(SELECT 1 FROM messages WHERE id = $1 AND conversation_id = $2)
		`, req.ReplyToMsgId, req.ConversationId).Scan(&replyExists); err != nil || !replyExists {
			return out, ErrNotFound
		}
		r := req.ReplyToMsgId
		replyTo = &r
	}

	var seq int64
	if err := tx.QueryRow(ctx, `
		UPDATE conversations SET next_seq = next_seq + 1, updated_at = now()
		WHERE id = $1 RETURNING next_seq
	`, req.ConversationId).Scan(&seq); err != nil {
		return out, err
	}

	kind := int(req.MsgKind)
	if kind < 1 || kind > 6 {
		kind = 1
	}

	msgID := uuid.NewString()
	var createdAt time.Time
	if err := tx.QueryRow(ctx, `
		INSERT INTO messages (id, conversation_id, seq, client_msg_id, sender_id, sender_device, reply_to_msg_id, msg_kind)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING created_at
	`, msgID, req.ConversationId, seq, req.ClientMsgId, senderID, senderDeviceID, replyTo, kind).Scan(&createdAt); err != nil {
		return out, err
	}

	for _, env := range validEnvs {
		if _, err := tx.Exec(ctx, `
			INSERT INTO message_envelopes (message_id, recipient_device_id, protocol_version, ciphertext)
			VALUES ($1, $2, $3, $4)
			ON CONFLICT (message_id, recipient_device_id) DO NOTHING
		`, msgID, env.RecipientDeviceId, int(env.ProtocolVersion), env.Ciphertext); err != nil {
			return out, err
		}
	}

	// Sender has implicitly read & delivered up to this seq.
	_, _ = tx.Exec(ctx, `
		UPDATE conversation_members
		SET last_read_seq = GREATEST(last_read_seq, $3), last_deliv_seq = GREATEST(last_deliv_seq, $3)
		WHERE conversation_id = $1 AND user_id = $2
	`, req.ConversationId, senderID, seq)

	if err := tx.Commit(ctx); err != nil {
		return out, err
	}

	members, _ := s.MemberIDs(ctx, req.ConversationId)
	return PersistedMessage{
		ServerMsgID: msgID,
		Seq:         uint64(seq),
		CreatedAtMs: createdAt.UnixMilli(),
		Members:     members,
	}, nil
}

func (s *Service) Sync(ctx context.Context, userID, deviceID, convID string, afterSeq uint64, limit uint32) (*stillv1.SyncResp, error) {
	return s.syncInternal(ctx, userID, deviceID, convID, afterSeq, 0, limit)
}

func (s *Service) SyncBefore(ctx context.Context, userID, deviceID, convID string, beforeSeq uint64, limit uint32) (*stillv1.SyncResp, error) {
	return s.syncInternal(ctx, userID, deviceID, convID, 0, beforeSeq, limit)
}

func (s *Service) syncInternal(ctx context.Context, userID, deviceID, convID string, afterSeq, beforeSeq uint64, limit uint32) (*stillv1.SyncResp, error) {
	ok, err := s.IsMember(ctx, convID, userID)
	if err != nil || !ok {
		return nil, ErrForbidden
	}
	if limit == 0 || limit > 100 {
		limit = 50
	}
	var latestSeq int64
	_ = s.pool.QueryRow(ctx, `SELECT next_seq FROM conversations WHERE id = $1`, convID).Scan(&latestSeq)

	var rows pgx.Rows
	if beforeSeq > 0 {
		rows, err = s.pool.Query(ctx, `
			SELECT m.id, m.conversation_id, m.seq, m.client_msg_id,
			       COALESCE(m.sender_id::text, ''), COALESCE(m.sender_device::text, ''),
			       COALESCE(m.reply_to_msg_id::text, ''), m.msg_kind, m.created_at, m.edited_at, m.unsent_at,
			       e.recipient_device_id, e.protocol_version, e.ciphertext
			FROM messages m
			LEFT JOIN message_envelopes e
			  ON e.message_id = m.id AND e.recipient_device_id = $2
			WHERE m.conversation_id = $1 AND m.seq < $3
			ORDER BY m.seq DESC
			LIMIT $4
		`, convID, deviceID, int64(beforeSeq), limit+1)
	} else {
		rows, err = s.pool.Query(ctx, `
			SELECT m.id, m.conversation_id, m.seq, m.client_msg_id,
			       COALESCE(m.sender_id::text, ''), COALESCE(m.sender_device::text, ''),
			       COALESCE(m.reply_to_msg_id::text, ''), m.msg_kind, m.created_at, m.edited_at, m.unsent_at,
			       e.recipient_device_id, e.protocol_version, e.ciphertext
			FROM messages m
			LEFT JOIN message_envelopes e
			  ON e.message_id = m.id AND e.recipient_device_id = $2
			WHERE m.conversation_id = $1 AND m.seq > $3
			ORDER BY m.seq ASC
			LIMIT $4
		`, convID, deviceID, int64(afterSeq), limit+1)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	events := make([]*stillv1.MessageEvent, 0)
	for rows.Next() {
		var ev stillv1.MessageEvent
		var seq int64
		var kind int
		var created time.Time
		var edited, unsent *time.Time
		var envDev *string
		var envProto *int
		var envCT []byte
		if err := rows.Scan(
			&ev.ServerMsgId, &ev.ConversationId, &seq, &ev.ClientMsgId, &ev.SenderId, &ev.SenderDeviceId,
			&ev.ReplyToMsgId, &kind, &created, &edited, &unsent, &envDev, &envProto, &envCT,
		); err != nil {
			continue
		}
		ev.Seq = uint64(seq)
		ev.MsgKind = stillv1.MessageKind(kind)
		ev.CreatedAtMs = created.UnixMilli()
		if edited != nil {
			ev.EditedAtMs = edited.UnixMilli()
		}
		if unsent != nil {
			ev.UnsentAtMs = unsent.UnixMilli()
		} else if envDev != nil && envProto != nil {
			ev.Envelope = &stillv1.CiphertextEnvelope{
				RecipientDeviceId: *envDev,
				ProtocolVersion:   uint32(*envProto),
				Ciphertext:        envCT,
			}
		}
		events = append(events, &ev)
	}

	hasMore := len(events) > int(limit)
	if hasMore {
		events = events[:limit]
	}

	// Keep chronological ASC order when paging backward.
	if beforeSeq > 0 {
		for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
			events[i], events[j] = events[j], events[i]
		}
	}

	// Attach current reaction states for returned messages.
	for _, ev := range events {
		rRows, err := s.pool.Query(ctx, `
			SELECT user_id, emoji_cipher, updated_at FROM message_reactions WHERE message_id = $1
		`, ev.ServerMsgId)
		if err != nil {
			continue
		}
		for rRows.Next() {
			var rs stillv1.ReactionState
			var upd time.Time
			if err := rRows.Scan(&rs.UserId, &rs.EmojiCipher, &upd); err == nil {
				rs.UpdatedAtMs = upd.UnixMilli()
				ev.Reactions = append(ev.Reactions, &rs)
			}
		}
		rRows.Close()
	}

	return &stillv1.SyncResp{
		ConversationId: convID,
		Messages:       events,
		HasMore:        hasMore,
		LatestSeq:      uint64(latestSeq),
	}, nil
}

// ReactionBackfillItem returns updated reactions on older messages since a timestamp cursor.
type ReactionBackfillItem struct {
	MessageID   string `json:"message_id"`
	UserID      string `json:"user_id"`
	EmojiCipher []byte `json:"emoji_cipher"`
	UpdatedAtMs int64  `json:"updated_at_ms"`
}

func (s *Service) HandleReactionsBackfill(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	convID := chi.URLParam(r, "id")
	if _, err := uuid.Parse(convID); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_id", "invalid conversation id")
		return
	}
	ok, err := s.IsMember(r.Context(), convID, claims.Subject)
	if err != nil || !ok {
		httputil.WriteError(w, http.StatusForbidden, "forbidden", "not a conversation member")
		return
	}
	sinceMs, _ := strconv.ParseInt(r.URL.Query().Get("since_ms"), 10, 64)
	since := time.UnixMilli(sinceMs)
	rows, err := s.pool.Query(r.Context(), `
		SELECT mr.message_id, mr.user_id, mr.emoji_cipher, mr.updated_at
		FROM message_reactions mr
		JOIN messages m ON m.id = mr.message_id
		WHERE m.conversation_id = $1 AND mr.updated_at > $2
		ORDER BY mr.updated_at ASC
		LIMIT 500
	`, convID, since)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to fetch reactions")
		return
	}
	defer rows.Close()
	items := make([]ReactionBackfillItem, 0)
	var maxMs int64 = sinceMs
	for rows.Next() {
		var it ReactionBackfillItem
		var upd time.Time
		if err := rows.Scan(&it.MessageID, &it.UserID, &it.EmojiCipher, &upd); err == nil {
			it.UpdatedAtMs = upd.UnixMilli()
			if it.UpdatedAtMs > maxMs {
				maxMs = it.UpdatedAtMs
			}
			items = append(items, it)
		}
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"reactions":   items,
		"next_since":  maxMs,
	})
}

func (s *Service) Edit(ctx context.Context, userID string, req *stillv1.EditMessageReq) (time.Time, error) {
	if _, err := uuid.Parse(req.ConversationId); err != nil {
		return time.Time{}, fmt.Errorf("invalid conversation_id")
	}
	if _, err := uuid.Parse(req.MessageId); err != nil {
		return time.Time{}, fmt.Errorf("invalid message_id")
	}
	ok, err := s.IsMember(ctx, req.ConversationId, userID)
	if err != nil || !ok {
		return time.Time{}, ErrForbidden
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return time.Time{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	memberDevices, err := s.loadMemberDeviceStatesTx(ctx, tx, req.ConversationId)
	if err != nil {
		return time.Time{}, err
	}
	validEnvs, err := filterAuthorizedEnvelopes(req.Envelopes, memberDevices)
	if err != nil {
		return time.Time{}, err
	}

	var editedAt time.Time
	err = tx.QueryRow(ctx, `
		UPDATE messages SET edited_at = now()
		WHERE id = $1 AND conversation_id = $2 AND sender_id = $3 AND unsent_at IS NULL
		RETURNING edited_at
	`, req.MessageId, req.ConversationId, userID).Scan(&editedAt)
	if err != nil {
		return time.Time{}, ErrNotFound
	}
	for _, env := range validEnvs {
		if _, err := tx.Exec(ctx, `
			INSERT INTO message_envelopes (message_id, recipient_device_id, protocol_version, ciphertext)
			VALUES ($1, $2, $3, $4)
			ON CONFLICT (message_id, recipient_device_id)
			DO UPDATE SET protocol_version = EXCLUDED.protocol_version, ciphertext = EXCLUDED.ciphertext
		`, req.MessageId, env.RecipientDeviceId, int(env.ProtocolVersion), env.Ciphertext); err != nil {
			return time.Time{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return time.Time{}, err
	}
	return editedAt, nil
}

func (s *Service) Unsend(ctx context.Context, userID string, req *stillv1.UnsendMessageReq) (time.Time, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return time.Time{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var unsentAt time.Time
	err = tx.QueryRow(ctx, `
		UPDATE messages m SET unsent_at = now()
		WHERE m.id = $1 AND m.conversation_id = $2
		  AND (m.sender_id = $3 OR EXISTS (
		    SELECT 1 FROM conversation_members cm
		    JOIN conversations c ON c.id = cm.conversation_id
		    WHERE cm.conversation_id = m.conversation_id AND cm.user_id = $3 AND c.kind = 2 AND cm.role = 1
		  ))
		RETURNING m.unsent_at
	`, req.MessageId, req.ConversationId, userID).Scan(&unsentAt)
	if err != nil {
		return time.Time{}, ErrNotFound
	}
	// Permanently purge encrypted payloads & reactions on unsend.
	_, _ = tx.Exec(ctx, `DELETE FROM message_envelopes WHERE message_id = $1`, req.MessageId)
	_, _ = tx.Exec(ctx, `DELETE FROM message_reactions WHERE message_id = $1`, req.MessageId)
	if err := tx.Commit(ctx); err != nil {
		return time.Time{}, err
	}
	return unsentAt, nil
}

// SetReaction validates membership AND verifies message_id belongs to conversation_id (SEC-04).
func (s *Service) SetReaction(ctx context.Context, userID string, req *stillv1.ReactionReq) (bool, error) {
	if _, err := uuid.Parse(req.ConversationId); err != nil {
		return false, fmt.Errorf("invalid conversation_id")
	}
	if _, err := uuid.Parse(req.MessageId); err != nil {
		return false, fmt.Errorf("invalid message_id")
	}
	ok, err := s.IsMember(ctx, req.ConversationId, userID)
	if err != nil || !ok {
		return false, ErrForbidden
	}
	var belongs bool
	if err := s.pool.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM messages
			WHERE id = $1 AND conversation_id = $2 AND unsent_at IS NULL
		)
	`, req.MessageId, req.ConversationId).Scan(&belongs); err != nil {
		return false, err
	}
	if !belongs {
		return false, ErrNotFound
	}
	if len(req.EmojiCipher) == 0 {
		_, err := s.pool.Exec(ctx, `DELETE FROM message_reactions WHERE message_id = $1 AND user_id = $2`, req.MessageId, userID)
		return true, err // cleared
	}
	if len(req.EmojiCipher) > (64 << 10) {
		return false, fmt.Errorf("reaction payload too large")
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO message_reactions (message_id, user_id, emoji_cipher, updated_at)
		VALUES ($1, $2, $3, now())
		ON CONFLICT (message_id, user_id)
		DO UPDATE SET emoji_cipher = EXCLUDED.emoji_cipher, updated_at = now()
	`, req.MessageId, userID, req.EmojiCipher)
	return false, err
}

func (s *Service) UpdateReceipt(ctx context.Context, userID string, ev *stillv1.ReceiptEvent) (bool, error) {
	ok, err := s.IsMember(ctx, ev.ConversationId, userID)
	if err != nil || !ok {
		return false, ErrForbidden
	}
	if ev.Kind == stillv1.ReceiptEvent_KIND_READ {
		_, err = s.pool.Exec(ctx, `
			UPDATE conversation_members
			SET last_read_seq = GREATEST(last_read_seq, $3), last_deliv_seq = GREATEST(last_deliv_seq, $3)
			WHERE conversation_id = $1 AND user_id = $2
		`, ev.ConversationId, userID, int64(ev.UpToSeq))
		var show bool
		_ = s.pool.QueryRow(ctx, `SELECT show_read_rcpts FROM users WHERE id = $1`, userID).Scan(&show)
		return show, err
	}
	_, err = s.pool.Exec(ctx, `
		UPDATE conversation_members
		SET last_deliv_seq = GREATEST(last_deliv_seq, $3)
		WHERE conversation_id = $1 AND user_id = $2
	`, ev.ConversationId, userID, int64(ev.UpToSeq))
	return true, err
}

// REST sync endpoint supporting both forward delta sync (after_seq) and history backfill (before_seq).
func (s *Service) HandleSyncREST(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	convID := chi.URLParam(r, "id")
	if _, err := uuid.Parse(convID); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "bad_id", "invalid conversation id")
		return
	}
	limit64, _ := strconv.ParseUint(r.URL.Query().Get("limit"), 10, 32)
	var resp *stillv1.SyncResp
	var err error
	if beforeStr := r.URL.Query().Get("before_seq"); beforeStr != "" {
		beforeSeq, pErr := strconv.ParseUint(beforeStr, 10, 64)
		if pErr != nil {
			httputil.WriteError(w, http.StatusBadRequest, "bad_before_seq", "invalid before_seq")
			return
		}
		resp, err = s.SyncBefore(r.Context(), claims.Subject, claims.DeviceID, convID, beforeSeq, uint32(limit64))
	} else {
		afterSeq, _ := strconv.ParseUint(r.URL.Query().Get("after_seq"), 10, 64)
		resp, err = s.Sync(r.Context(), claims.Subject, claims.DeviceID, convID, afterSeq, uint32(limit64))
	}
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, ErrForbidden) {
			status = http.StatusForbidden
		}
		httputil.WriteError(w, status, "sync_error", err.Error())
		return
	}
	httputil.WriteJSON(w, http.StatusOK, resp)
}
