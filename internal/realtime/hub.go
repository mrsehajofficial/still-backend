package realtime

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"crypto/ed25519"

	"github.com/coder/websocket"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	stillv1 "github.com/stillapp/still/backend/gen/still/v1"
	"github.com/stillapp/still/backend/internal/auth"
	"github.com/stillapp/still/backend/internal/calls"
	"github.com/stillapp/still/backend/internal/conversations"
	"github.com/stillapp/still/backend/internal/messages"
	"github.com/stillapp/still/backend/internal/observability"
	"github.com/stillapp/still/backend/internal/push"
	"github.com/stillapp/still/backend/internal/ratelimit"
	"google.golang.org/protobuf/proto"
)

const (
	writeQueueCap  = 256
	pingInterval   = 25 * time.Second
	writeTimeout   = 10 * time.Second
	maxFrameBytes  = 1 << 20 // 1 MiB max WS protobuf frame
	pubsubChannel  = "still:events"
	controlChannel = "still:control"
	pushQueueCap   = 1024
	pushWorkers    = 4
)

type pubsubEnvelope struct {
	TargetUserID string `json:"u"`
	FrameBytes   []byte `json:"f"`
}

type controlEvent struct {
	Action       string `json:"action"` // disconnect_device | disconnect_user | disconnect_others
	UserID       string `json:"user_id"`
	DeviceID     string `json:"device_id,omitempty"`
	KeepDeviceID string `json:"keep_device_id,omitempty"`
}

type pushJob struct {
	userID string
	convID string
	itemID string
	kind   string
}

type client struct {
	userID   string
	deviceID string
	conn     *websocket.Conn
	sendCh   chan []byte
	done     chan struct{}
	once     sync.Once
}

func (c *client) close() {
	c.once.Do(func() {
		close(c.done)
		_ = c.conn.Close(websocket.StatusNormalClosure, "closing")
	})
}

func (c *client) enqueue(b []byte) bool {
	select {
	case c.sendCh <- b:
		return true
	default:
		// Slow client: drop connection cleanly; delta sync recovers seamlessly on reconnect.
		c.close()
		return false
	}
}

type Hub struct {
	pool             *pgxpool.Pool
	rdb              *redis.Client
	jwtPub           ed25519.PublicKey
	msgs             *messages.Service
	calls            *calls.Service
	push             push.Sender
	metrics          *observability.Metrics
	log              *slog.Logger
	sessionValidator auth.SessionValidator
	limiter          *ratelimit.Limiter

	mu         sync.RWMutex
	byUser     map[string]map[string]*client // userID -> deviceID -> client
	cancel     context.CancelFunc
	pushCh     chan pushJob
	workerWg   sync.WaitGroup
}

func (h *Hub) SetSessionValidator(v auth.SessionValidator) {
	h.sessionValidator = v
}

func (h *Hub) SetLimiter(l *ratelimit.Limiter) {
	h.limiter = l
}

func NewHub(
	pool *pgxpool.Pool,
	rdb *redis.Client,
	jwtPub ed25519.PublicKey,
	msgs *messages.Service,
	callsSvc *calls.Service,
	pushSender push.Sender,
	metrics *observability.Metrics,
	log *slog.Logger,
) *Hub {
	return &Hub{
		pool:    pool,
		rdb:     rdb,
		jwtPub:  jwtPub,
		msgs:    msgs,
		calls:   callsSvc,
		push:    pushSender,
		metrics: metrics,
		log:     log,
		byUser:  make(map[string]map[string]*client),
	}
}

// Start begins Redis Pub/Sub fan-out (with automatic resubscribe on disconnect) and async FCM push workers.
func (h *Hub) Start(ctx context.Context) {
	subCtx, cancel := context.WithCancel(ctx)
	h.cancel = cancel
	h.pushCh = make(chan pushJob, pushQueueCap)
	for i := 0; i < pushWorkers; i++ {
		h.workerWg.Add(1)
		go func() {
			defer h.workerWg.Done()
			for {
				select {
				case <-subCtx.Done():
					return
				case job, ok := <-h.pushCh:
					if !ok {
						return
					}
					pCtx, pCancel := context.WithTimeout(subCtx, 10*time.Second)
					h.sendOfflinePushSync(pCtx, job.userID, job.convID, job.itemID, job.kind)
					pCancel()
				}
			}
		}()
	}

	if h.rdb == nil {
		return
	}
	go func() {
		backoff := 500 * time.Millisecond
		for {
			if subCtx.Err() != nil {
				return
			}
			sub := h.rdb.Subscribe(subCtx, pubsubChannel, controlChannel)
			ch := sub.Channel()
			for {
				select {
				case <-subCtx.Done():
					_ = sub.Close()
					return
				case msg, ok := <-ch:
					if !ok {
						_ = sub.Close()
						if h.log != nil {
							h.log.Warn("redis_pubsub_dropped_reconnecting", "backoff", backoff.String())
						}
						goto reconnect
					}
					backoff = 500 * time.Millisecond
					if msg.Channel == controlChannel {
						var ce controlEvent
						if err := json.Unmarshal([]byte(msg.Payload), &ce); err == nil {
							h.applyControlLocal(ce)
						}
					} else {
						var env pubsubEnvelope
						if err := json.Unmarshal([]byte(msg.Payload), &env); err == nil {
							h.deliverLocal(env.TargetUserID, env.FrameBytes)
						}
					}
				}
			}
		reconnect:
			select {
			case <-subCtx.Done():
				return
			case <-time.After(backoff):
				if backoff < 15*time.Second {
					backoff *= 2
				}
			}
		}
	}()
}

func (h *Hub) applyControlLocal(ce controlEvent) {
	switch ce.Action {
	case "disconnect_device":
		h.disconnectLocal(ce.UserID, ce.DeviceID, "")
	case "disconnect_user":
		h.disconnectLocal(ce.UserID, "", "")
	case "disconnect_others":
		h.disconnectLocal(ce.UserID, "", ce.KeepDeviceID)
	}
}

func (h *Hub) disconnectLocal(userID, targetDeviceID, keepDeviceID string) {
	h.mu.RLock()
	devs := h.byUser[userID]
	var toClose []*client
	for devID, cl := range devs {
		if targetDeviceID != "" && devID != targetDeviceID {
			continue
		}
		if keepDeviceID != "" && devID == keepDeviceID {
			continue
		}
		toClose = append(toClose, cl)
	}
	h.mu.RUnlock()
	for _, cl := range toClose {
		cl.close()
	}
}

func (h *Hub) publishControl(ce controlEvent) {
	h.applyControlLocal(ce)
	if h.rdb != nil {
		if raw, err := json.Marshal(ce); err == nil {
			_ = h.rdb.Publish(context.Background(), controlChannel, raw).Err()
		}
	}
}

// DisconnectDevice immediately closes active WebSockets for a revoked device across nodes.
func (h *Hub) DisconnectDevice(userID, deviceID string) {
	h.publishControl(controlEvent{Action: "disconnect_device", UserID: userID, DeviceID: deviceID})
}

// DisconnectUser immediately closes all active WebSockets for a user across nodes.
func (h *Hub) DisconnectUser(userID string) {
	h.publishControl(controlEvent{Action: "disconnect_user", UserID: userID})
}

// DisconnectOtherDevices closes every WebSocket for a user except keepDeviceID.
func (h *Hub) DisconnectOtherDevices(userID, keepDeviceID string) {
	h.publishControl(controlEvent{Action: "disconnect_others", UserID: userID, KeepDeviceID: keepDeviceID})
}

func (h *Hub) Stop() {
	if h.cancel != nil {
		h.cancel()
	}
	h.workerWg.Wait()
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, devs := range h.byUser {
		for _, c := range devs {
			c.close()
		}
	}
}

func (h *Hub) HandleWS(w http.ResponseWriter, r *http.Request) {
	// Strict Authorization header auth only (?token= query param removed to prevent proxy log leakage, SEC-10).
	token := auth.ExtractBearerToken(r)
	if token == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	claims, err := auth.VerifyJWT(h.jwtPub, token, "access", time.Now())
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if h.sessionValidator != nil {
		active, vErr := h.sessionValidator.IsSessionActive(r.Context(), claims.Subject, claims.DeviceID, claims.SessionID)
		if vErr != nil || !active {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		CompressionMode: websocket.CompressionDisabled, // Avoid CRIME/BREACH on E2EE payloads.
	})
	if err != nil {
		return
	}
	conn.SetReadLimit(maxFrameBytes)

	c := &client{
		userID:   claims.Subject,
		deviceID: claims.DeviceID,
		conn:     conn,
		sendCh:   make(chan []byte, writeQueueCap),
		done:     make(chan struct{}),
	}
	h.register(c)
	defer h.unregister(c)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	// Writer pump (single goroutine owns writes to preserve frame ordering).
	go h.writePump(ctx, c)
	// Read pump.
	h.readPump(ctx, c)
}

func (h *Hub) register(c *client) {
	h.mu.Lock()
	if h.byUser[c.userID] == nil {
		h.byUser[c.userID] = make(map[string]*client)
	}
	if prev, exists := h.byUser[c.userID][c.deviceID]; exists {
		prev.close()
	}
	h.byUser[c.userID][c.deviceID] = c
	h.mu.Unlock()
	if h.metrics != nil {
		h.metrics.WSConnections.Inc()
	}
	if h.rdb != nil {
		_ = h.rdb.Set(context.Background(), "presence:"+c.userID, "1", 90*time.Second).Err()
	}
}

func (h *Hub) unregister(c *client) {
	h.mu.Lock()
	devs := h.byUser[c.userID]
	stillOnline := false
	if devs != nil {
		if devs[c.deviceID] == c {
			delete(devs, c.deviceID)
		}
		if len(devs) == 0 {
			delete(h.byUser, c.userID)
		} else {
			stillOnline = true
		}
	}
	h.mu.Unlock()
	c.close()
	if h.metrics != nil {
		h.metrics.WSConnections.Dec()
	}
	if !stillOnline {
		now := time.Now()
		if h.rdb != nil {
			_ = h.rdb.Del(context.Background(), "presence:"+c.userID).Err()
		}
		if h.pool != nil {
			_, _ = h.pool.Exec(context.Background(), `UPDATE users SET last_seen_at = $2 WHERE id = $1`, c.userID, now)
		}
	}
}

func (h *Hub) writePump(ctx context.Context, c *client) {
	ticker := time.NewTicker(pingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.done:
			return
		case payload := <-c.sendCh:
			wCtx, cancel := context.WithTimeout(ctx, writeTimeout)
			err := c.conn.Write(wCtx, websocket.MessageBinary, payload)
			cancel()
			if err != nil {
				c.close()
				return
			}
		case <-ticker.C:
			if h.rdb != nil {
				_ = h.rdb.Expire(context.Background(), "presence:"+c.userID, 90*time.Second).Err()
			}
			pCtx, cancel := context.WithTimeout(ctx, writeTimeout)
			err := c.conn.Ping(pCtx)
			cancel()
			if err != nil {
				c.close()
				return
			}
		}
	}
}

func (h *Hub) readPump(ctx context.Context, c *client) {
	for {
		typ, data, err := c.conn.Read(ctx)
		if err != nil {
			return
		}
		if typ != websocket.MessageBinary {
			continue
		}
		var frame stillv1.ClientFrame
		if err := proto.Unmarshal(data, &frame); err != nil {
			h.sendFrame(c, &stillv1.ServerFrame{
				ReqId:      0,
				ServerTsMs: time.Now().UnixMilli(),
				Payload: &stillv1.ServerFrame_Error{
					Error: &stillv1.ErrorFrame{Code: "bad_frame", Message: "invalid protobuf"},
				},
			})
			continue
		}
		h.dispatch(ctx, c, &frame)
	}
}

func (h *Hub) dispatch(ctx context.Context, c *client, frame *stillv1.ClientFrame) {
	now := time.Now()
	switch p := frame.Payload.(type) {
	case *stillv1.ClientFrame_Ping:
		h.sendFrame(c, &stillv1.ServerFrame{
			ReqId:      frame.ReqId,
			ServerTsMs: now.UnixMilli(),
			Payload:    &stillv1.ServerFrame_Pong{Pong: &stillv1.Pong{ClientTsMs: p.Ping.ClientTsMs}},
		})

	case *stillv1.ClientFrame_SendMessage:
		if !h.allowWSFrame(ctx, c, "ws_msg", 40, 10*time.Second) {
			h.sendError(c, frame.ReqId, "rate_limited", "sending too fast, slow down", true)
			return
		}
		if len(p.SendMessage.Envelopes) == 0 {
			h.sendError(c, frame.ReqId, "missing_envelopes", "at least one device envelope is required", false)
			return
		}
		start := time.Now()
		res, err := h.msgs.Persist(ctx, c.userID, c.deviceID, p.SendMessage)
		if err != nil {
			h.sendError(c, frame.ReqId, "send_failed", err.Error(), false)
			return
		}
		if h.metrics != nil {
			h.metrics.MessagesSent.Inc()
			h.metrics.MessageAckDur.Observe(time.Since(start).Seconds())
		}
		h.sendFrame(c, &stillv1.ServerFrame{
			ReqId:      frame.ReqId,
			ServerTsMs: time.Now().UnixMilli(),
			Payload: &stillv1.ServerFrame_MessageAck{
				MessageAck: &stillv1.MessageAck{
					ClientMsgId:    p.SendMessage.ClientMsgId,
					ServerMsgId:    res.ServerMsgID,
					ConversationId: p.SendMessage.ConversationId,
					Seq:            res.Seq,
					CreatedAtMs:    res.CreatedAtMs,
					Deduplicated:   res.Deduplicated,
				},
			},
		})
		if res.Deduplicated {
			return
		}
		// Fan out device-specific ciphertext envelope to online recipients; wake offline via FCM.
		envByDevice := make(map[string]*stillv1.CiphertextEnvelope, len(p.SendMessage.Envelopes))
		for _, env := range p.SendMessage.Envelopes {
			envByDevice[env.RecipientDeviceId] = env
		}
		for _, memberID := range res.Members {
			if memberID == c.userID {
				// Deliver to sender's other devices if an envelope exists.
				h.deliverMessageEnvelopes(ctx, memberID, c.deviceID, c.deviceID, p.SendMessage, res, c.userID, envByDevice)
				continue
			}
			delivered := h.deliverMessageEnvelopes(ctx, memberID, "", c.deviceID, p.SendMessage, res, c.userID, envByDevice)
			if !delivered && h.push != nil {
				h.sendOfflinePush(ctx, memberID, p.SendMessage.ConversationId, res.ServerMsgID, "message")
			}
		}

	case *stillv1.ClientFrame_Sync:
		resp, err := h.msgs.Sync(ctx, c.userID, c.deviceID, p.Sync.ConversationId, p.Sync.AfterSeq, p.Sync.Limit)
		if err != nil {
			h.sendError(c, frame.ReqId, "sync_failed", err.Error(), true)
			return
		}
		h.sendFrame(c, &stillv1.ServerFrame{
			ReqId:      frame.ReqId,
			ServerTsMs: time.Now().UnixMilli(),
			Payload:    &stillv1.ServerFrame_SyncResp{SyncResp: resp},
		})

	case *stillv1.ClientFrame_Typing:
		if !h.allowWSFrame(ctx, c, "ws_typing", 20, 10*time.Second) {
			return
		}
		if ok, _ := h.msgs.IsMember(ctx, p.Typing.ConversationId, c.userID); !ok {
			return
		}
		var showTyping bool
		_ = h.pool.QueryRow(ctx, `SELECT show_typing FROM users WHERE id = $1`, c.userID).Scan(&showTyping)
		if !showTyping {
			return
		}
		p.Typing.UserId = c.userID
		members, _ := h.msgs.MemberIDs(ctx, p.Typing.ConversationId)
		out := &stillv1.ServerFrame{
			ServerTsMs: time.Now().UnixMilli(),
			Payload:    &stillv1.ServerFrame_Typing{Typing: p.Typing},
		}
		h.broadcastMembers(members, c.userID, out)

	case *stillv1.ClientFrame_Receipt:
		shouldBroadcast, err := h.msgs.UpdateReceipt(ctx, c.userID, p.Receipt)
		if err != nil || !shouldBroadcast {
			return
		}
		p.Receipt.UserId = c.userID
		members, _ := h.msgs.MemberIDs(ctx, p.Receipt.ConversationId)
		h.broadcastMembers(members, c.userID, &stillv1.ServerFrame{
			ServerTsMs: time.Now().UnixMilli(),
			Payload:    &stillv1.ServerFrame_Receipt{Receipt: p.Receipt},
		})

	case *stillv1.ClientFrame_EditMessage:
		editedAt, err := h.msgs.Edit(ctx, c.userID, p.EditMessage)
		if err != nil {
			h.sendError(c, frame.ReqId, "edit_failed", err.Error(), false)
			return
		}
		members, _ := h.msgs.MemberIDs(ctx, p.EditMessage.ConversationId)
		envByDev := make(map[string]*stillv1.CiphertextEnvelope, len(p.EditMessage.Envelopes))
		for _, e := range p.EditMessage.Envelopes {
			envByDev[e.RecipientDeviceId] = e
		}
		for _, uid := range members {
			h.mu.RLock()
			devs := h.byUser[uid]
			targets := make([]*client, 0, len(devs))
			for _, cl := range devs {
				targets = append(targets, cl)
			}
			h.mu.RUnlock()
			for _, cl := range targets {
				// Never leak another device's Signal ciphertext to a mismatched device.
				env := envByDev[cl.deviceID]
				if env == nil {
					continue
				}
				h.sendFrame(cl, &stillv1.ServerFrame{
					ServerTsMs: time.Now().UnixMilli(),
					Payload: &stillv1.ServerFrame_Mutation{
						Mutation: &stillv1.MessageMutationEvent{
							Kind:           stillv1.MessageMutationEvent_KIND_EDITED,
							ConversationId: p.EditMessage.ConversationId,
							MessageId:      p.EditMessage.MessageId,
							ActorUserId:    c.userID,
							UpdatedAtMs:    editedAt.UnixMilli(),
							EditedEnvelope: env,
						},
					},
				})
			}
		}

	case *stillv1.ClientFrame_UnsendMessage:
		unsentAt, err := h.msgs.Unsend(ctx, c.userID, p.UnsendMessage)
		if err != nil {
			h.sendError(c, frame.ReqId, "unsend_failed", err.Error(), false)
			return
		}
		members, _ := h.msgs.MemberIDs(ctx, p.UnsendMessage.ConversationId)
		h.broadcastMembers(members, "", &stillv1.ServerFrame{
			ServerTsMs: time.Now().UnixMilli(),
			Payload: &stillv1.ServerFrame_Mutation{
				Mutation: &stillv1.MessageMutationEvent{
					Kind:           stillv1.MessageMutationEvent_KIND_UNSENT,
					ConversationId: p.UnsendMessage.ConversationId,
					MessageId:      p.UnsendMessage.MessageId,
					ActorUserId:    c.userID,
					UpdatedAtMs:    unsentAt.UnixMilli(),
				},
			},
		})

	case *stillv1.ClientFrame_Reaction:
		if !h.allowWSFrame(ctx, c, "ws_reaction", 30, 10*time.Second) {
			h.sendError(c, frame.ReqId, "rate_limited", "too many reactions, slow down", true)
			return
		}
		cleared, err := h.msgs.SetReaction(ctx, c.userID, p.Reaction)
		if err != nil {
			h.sendError(c, frame.ReqId, "reaction_failed", err.Error(), false)
			return
		}
		kind := stillv1.MessageMutationEvent_KIND_REACTION_UPSERT
		if cleared {
			kind = stillv1.MessageMutationEvent_KIND_REACTION_CLEAR
		}
		members, _ := h.msgs.MemberIDs(ctx, p.Reaction.ConversationId)
		out := &stillv1.ServerFrame{
			ServerTsMs: time.Now().UnixMilli(),
			Payload: &stillv1.ServerFrame_Mutation{
				Mutation: &stillv1.MessageMutationEvent{
					Kind:           kind,
					ConversationId: p.Reaction.ConversationId,
					MessageId:      p.Reaction.MessageId,
					ActorUserId:    c.userID,
					UpdatedAtMs:    time.Now().UnixMilli(),
					EmojiCipher:    p.Reaction.EmojiCipher,
				},
			},
		}
		for _, memberID := range members {
			delivered := h.publishUserFrame(ctx, memberID, out)
			if !delivered && memberID != c.userID && kind == stillv1.MessageMutationEvent_KIND_REACTION_UPSERT && h.push != nil {
				h.sendOfflinePush(ctx, memberID, p.Reaction.ConversationId, p.Reaction.MessageId, "reaction")
			}
		}

	case *stillv1.ClientFrame_PresenceSub:
		for _, uid := range p.PresenceSub.UserIds {
			if len(uid) == 0 {
				continue
			}
			online := h.isUserOnline(ctx, uid)
			var lastSeenMs int64
			var show bool
			var ls *time.Time
			_ = h.pool.QueryRow(ctx, `SELECT show_last_seen, last_seen_at FROM users WHERE id = $1`, uid).Scan(&show, &ls)
			if show && ls != nil {
				lastSeenMs = ls.UnixMilli()
			}
			if !show {
				online = false
			}
			h.sendFrame(c, &stillv1.ServerFrame{
				ServerTsMs: time.Now().UnixMilli(),
				Payload: &stillv1.ServerFrame_Presence{
					Presence: &stillv1.PresenceEvent{
						UserId:     uid,
						Online:     online,
						LastSeenMs: lastSeenMs,
					},
				},
			})
		}

	case *stillv1.ClientFrame_CallSignal:
		h.handleCallSignal(ctx, c, frame.ReqId, p.CallSignal)

	case *stillv1.ClientFrame_ThemeChange:
		if !conversations.ValidThemes[p.ThemeChange.ThemeId] {
			h.sendError(c, frame.ReqId, "invalid_theme", "unknown theme id", false)
			return
		}
		if ok, _ := h.msgs.IsMember(ctx, p.ThemeChange.ConversationId, c.userID); !ok {
			h.sendError(c, frame.ReqId, "forbidden", "not a conversation member", false)
			return
		}
		_, _ = h.pool.Exec(ctx, `UPDATE conversations SET theme_id = $2, updated_at = now() WHERE id = $1`, p.ThemeChange.ConversationId, p.ThemeChange.ThemeId)
		members, _ := h.msgs.MemberIDs(ctx, p.ThemeChange.ConversationId)
		h.broadcastMembers(members, "", &stillv1.ServerFrame{
			ServerTsMs: time.Now().UnixMilli(),
			Payload: &stillv1.ServerFrame_ThemeChange{
				ThemeChange: &stillv1.ThemeChangeEvent{
					ConversationId:  p.ThemeChange.ConversationId,
					ThemeId:         p.ThemeChange.ThemeId,
					ChangedByUserId: c.userID,
				},
			},
		})
	}
}

func (h *Hub) handleCallSignal(ctx context.Context, c *client, reqID uint64, sig *stillv1.CallSignal) {
	sig.FromUserId = c.userID
	sig.FromDeviceId = c.deviceID
	switch ev := sig.Event.(type) {
	case *stillv1.CallSignal_Invite:
		creds := h.calls.GenerateTURNCredentials(sig.ToUserId, time.Now())
		ev.Invite.IceServers = creds
		h.calls.RecordStart(ctx, sig.CallId, sig.ConversationId, c.userID, sig.ToUserId, ev.Invite.MediaKind)
		if h.metrics != nil {
			h.metrics.ActiveCalls.Inc()
		}
		// Send TURN credentials back to caller immediately.
		h.sendFrame(c, &stillv1.ServerFrame{
			ReqId:      reqID,
			ServerTsMs: time.Now().UnixMilli(),
			Payload: &stillv1.ServerFrame_CallSignal{
				CallSignal: &stillv1.CallSignal{
					CallId:         sig.CallId,
					ConversationId: sig.ConversationId,
					FromUserId:     c.userID,
					ToUserId:       sig.ToUserId,
					Event:          &stillv1.CallSignal_Ringing{Ringing: &stillv1.CallRinging{IceServers: h.calls.GenerateTURNCredentials(c.userID, time.Now())}},
				},
			},
		})
		if !h.publishUserFrame(ctx, sig.ToUserId, &stillv1.ServerFrame{
			ServerTsMs: time.Now().UnixMilli(),
			Payload:    &stillv1.ServerFrame_CallSignal{CallSignal: sig},
		}) {
			h.sendOfflinePush(ctx, sig.ToUserId, sig.ConversationId, sig.CallId, "call_invite")
		}
	case *stillv1.CallSignal_Answer:
		won, err := h.calls.ClaimAnswer(ctx, sig.CallId, c.deviceID)
		if err != nil || !won {
			h.sendError(c, reqID, "answered_elsewhere", "call already answered on another device", false)
			return
		}
		h.calls.RecordAnswered(ctx, sig.CallId)
		ev.Answer.IceServers = h.calls.GenerateTURNCredentials(sig.ToUserId, time.Now())
		h.publishUserFrame(ctx, sig.ToUserId, &stillv1.ServerFrame{
			ServerTsMs: time.Now().UnixMilli(),
			Payload:    &stillv1.ServerFrame_CallSignal{CallSignal: sig},
		})
	case *stillv1.CallSignal_Hangup:
		h.calls.RecordEnd(ctx, sig.CallId, ev.Hangup.Reason)
		if h.metrics != nil {
			h.metrics.ActiveCalls.Dec()
		}
		h.publishUserFrame(ctx, sig.ToUserId, &stillv1.ServerFrame{
			ServerTsMs: time.Now().UnixMilli(),
			Payload:    &stillv1.ServerFrame_CallSignal{CallSignal: sig},
		})
	default:
		h.publishUserFrame(ctx, sig.ToUserId, &stillv1.ServerFrame{
			ServerTsMs: time.Now().UnixMilli(),
			Payload:    &stillv1.ServerFrame_CallSignal{CallSignal: sig},
		})
	}
}

func (h *Hub) deliverMessageEnvelopes(
	ctx context.Context,
	userID string,
	skipDeviceID string,
	senderDeviceID string,
	req *stillv1.SendMessageReq,
	res messages.PersistedMessage,
	senderID string,
	envByDevice map[string]*stillv1.CiphertextEnvelope,
) bool {
	h.mu.RLock()
	devs := h.byUser[userID]
	targets := make([]*client, 0, len(devs))
	for devID, cl := range devs {
		if devID == skipDeviceID {
			continue
		}
		targets = append(targets, cl)
	}
	h.mu.RUnlock()

	deliveredAny := false
	for _, cl := range targets {
		env := envByDevice[cl.deviceID]
		if env == nil {
			continue
		}
		frame := &stillv1.ServerFrame{
			ServerTsMs: time.Now().UnixMilli(),
			Payload: &stillv1.ServerFrame_Message{
				Message: &stillv1.MessageEvent{
					ServerMsgId:    res.ServerMsgID,
					ConversationId: req.ConversationId,
					Seq:            res.Seq,
					ClientMsgId:    req.ClientMsgId,
					SenderId:       senderID,
					SenderDeviceId: senderDeviceID,
					ReplyToMsgId:   req.ReplyToMsgId,
					MsgKind:        req.MsgKind,
					CreatedAtMs:    res.CreatedAtMs,
					Envelope:       env,
				},
			},
		}
		if b, err := proto.Marshal(frame); err == nil {
			if cl.enqueue(b) {
				deliveredAny = true
			}
		}
	}
	// If no local device is connected, also check Redis Pub/Sub for cross-node delivery.
	if !deliveredAny && h.rdb != nil && skipDeviceID == "" {
		// Emit fallback envelope notification prompting delta sync if remote node hosts the user.
		if online := h.isUserOnline(ctx, userID); online {
			frame := &stillv1.ServerFrame{
				ServerTsMs: time.Now().UnixMilli(),
				Payload: &stillv1.ServerFrame_Message{
					Message: &stillv1.MessageEvent{
						ServerMsgId:    res.ServerMsgID,
						ConversationId: req.ConversationId,
						Seq:            res.Seq,
						ClientMsgId:    req.ClientMsgId,
						SenderId:       senderID,
						SenderDeviceId: senderDeviceID,
						MsgKind:        req.MsgKind,
						CreatedAtMs:    res.CreatedAtMs,
					},
				},
			}
			h.publishUserFrame(ctx, userID, frame)
			return true
		}
	}
	return deliveredAny
}

func (h *Hub) isUserOnline(ctx context.Context, userID string) bool {
	h.mu.RLock()
	_, local := h.byUser[userID]
	h.mu.RUnlock()
	if local {
		return true
	}
	if h.rdb == nil {
		return false
	}
	n, _ := h.rdb.Exists(ctx, "presence:"+userID).Result()
	return n > 0
}

func (h *Hub) broadcastMembers(members []string, skipUserID string, frame *stillv1.ServerFrame) {
	raw, err := proto.Marshal(frame)
	if err != nil {
		return
	}
	for _, uid := range members {
		if uid == skipUserID {
			continue
		}
		h.deliverLocal(uid, raw)
		if h.rdb != nil {
			if payload, err := json.Marshal(pubsubEnvelope{TargetUserID: uid, FrameBytes: raw}); err == nil {
				_ = h.rdb.Publish(context.Background(), pubsubChannel, payload).Err()
			}
		}
	}
}

func (h *Hub) publishUserFrame(ctx context.Context, userID string, frame *stillv1.ServerFrame) bool {
	raw, err := proto.Marshal(frame)
	if err != nil {
		return false
	}
	local := h.deliverLocal(userID, raw)
	if h.rdb != nil {
		if payload, err := json.Marshal(pubsubEnvelope{TargetUserID: userID, FrameBytes: raw}); err == nil {
			_ = h.rdb.Publish(ctx, pubsubChannel, payload).Err()
		}
	}
	return local
}

func (h *Hub) deliverLocal(userID string, raw []byte) bool {
	h.mu.RLock()
	devs := h.byUser[userID]
	targets := make([]*client, 0, len(devs))
	for _, cl := range devs {
		targets = append(targets, cl)
	}
	h.mu.RUnlock()
	sent := false
	for _, cl := range targets {
		if cl.enqueue(raw) {
			sent = true
		}
	}
	return sent
}

func (h *Hub) sendFrame(c *client, frame *stillv1.ServerFrame) {
	if raw, err := proto.Marshal(frame); err == nil {
		c.enqueue(raw)
	}
}

func (h *Hub) sendError(c *client, reqID uint64, code, msg string, retryable bool) {
	h.sendFrame(c, &stillv1.ServerFrame{
		ReqId:      reqID,
		ServerTsMs: time.Now().UnixMilli(),
		Payload: &stillv1.ServerFrame_Error{
			Error: &stillv1.ErrorFrame{Code: code, Message: msg, Retryable: retryable},
		},
	})
}

func (h *Hub) allowWSFrame(ctx context.Context, c *client, bucket string, limit int, window time.Duration) bool {
	if h.limiter == nil {
		return true
	}
	ok, err := h.limiter.Allow(ctx, bucket, c.deviceID, limit, window)
	if err != nil {
		return true
	}
	if !ok && h.metrics != nil {
		h.metrics.RateLimitDenied.WithLabelValues(bucket).Inc()
	}
	return ok
}

func (h *Hub) sendOfflinePush(ctx context.Context, userID, convID, itemID, kind string) {
	if h.push == nil {
		return
	}
	if h.pushCh != nil {
		select {
		case h.pushCh <- pushJob{userID: userID, convID: convID, itemID: itemID, kind: kind}:
			return
		default:
			if h.log != nil {
				h.log.Warn("push_queue_full_dropping_wakeup", "kind", kind)
			}
			return
		}
	}
	h.sendOfflinePushSync(ctx, userID, convID, itemID, kind)
}

func (h *Hub) sendOfflinePushSync(ctx context.Context, userID, convID, itemID, kind string) {
	if h.pool == nil || h.push == nil {
		return
	}
	rows, err := h.pool.Query(ctx, `
		SELECT fcm_token FROM devices
		WHERE user_id = $1 AND revoked_at IS NULL AND fcm_token IS NOT NULL AND fcm_token <> ''
	`, userID)
	if err != nil {
		return
	}
	defer rows.Close()
	var tokens []string
	for rows.Next() {
		var tok string
		if err := rows.Scan(&tok); err == nil {
			tokens = append(tokens, tok)
		}
	}
	if len(tokens) > 0 {
		// Data-only opaque wake-up payload: ZERO plaintext content sent to Google!
		_ = h.push.SendWakeup(ctx, tokens, map[string]string{
			"kind":            kind,
			"conversation_id": convID,
			"item_id":         itemID,
		})
	}
}
