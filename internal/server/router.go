package server

import (
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/stillapp/still/backend/internal/auth"
	"github.com/stillapp/still/backend/internal/billing"
	"github.com/stillapp/still/backend/internal/config"
	"github.com/stillapp/still/backend/internal/conversations"
	"github.com/stillapp/still/backend/internal/httputil"
	"github.com/stillapp/still/backend/internal/keys"
	"github.com/stillapp/still/backend/internal/mailer"
	"github.com/stillapp/still/backend/internal/media"
	"github.com/stillapp/still/backend/internal/messages"
	"github.com/stillapp/still/backend/internal/observability"
	"github.com/stillapp/still/backend/internal/ratelimit"
	"github.com/stillapp/still/backend/internal/realtime"
	"github.com/stillapp/still/backend/internal/users"
	"github.com/stillapp/still/backend/internal/web"
)

type Dependencies struct {
	Cfg     *config.Config
	Pool    *pgxpool.Pool
	Redis   *redis.Client
	Hub     *realtime.Hub
	Msgs    *messages.Service
	Media   *media.Handler
	Limiter *ratelimit.Limiter
	Metrics *observability.Metrics
	Mailer  mailer.Sender
}

func NewRouter(d Dependencies) http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RealIP)
	r.Use(middleware.RequestID)
	r.Use(middleware.Recoverer)
	r.Use(securityHeaders)
	if d.Metrics != nil {
		r.Use(metricsMiddleware(d.Metrics))
	}

	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	r.Get("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := d.Pool.Ping(r.Context()); err != nil {
			httputil.WriteError(w, http.StatusServiceUnavailable, "db_down", "database not ready")
			return
		}
		if d.Redis != nil {
			if err := d.Redis.Ping(r.Context()).Err(); err != nil {
				httputil.WriteError(w, http.StatusServiceUnavailable, "redis_down", "redis not ready")
				return
			}
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "ready"})
	})

	// Public showcase website, QR Web Connect portal, and legal/support pages.
	web.RegisterRoutes(r)
	registerLegalRoutes(r)

	validator := auth.NewPGSessionValidator(d.Pool)
	if d.Hub != nil {
		d.Hub.SetSessionValidator(validator)
		d.Hub.SetLimiter(d.Limiter)
	}
	if d.Media != nil {
		d.Media.SetLimiter(d.Limiter)
	}

	authH := auth.NewHandler(d.Pool, d.Cfg.JWTPrivateKey, d.Cfg.JWTPublicKey, d.Cfg.TOTPEncKey,
		d.Cfg.AccessTokenTTL, d.Cfg.RefreshTokenTTL, d.Limiter, d.Metrics)
	authH.SetPublicBaseURL(d.Cfg.PublicBaseURL)
	if d.Hub != nil {
		authH.SetRevoker(d.Hub)
	}
	if d.Mailer != nil {
		authH.SetMailer(d.Mailer, d.Cfg.PublicBaseURL)
	}

	usersH := users.NewHandler(d.Pool, d.Limiter)
	if d.Hub != nil {
		usersH.SetRevoker(d.Hub)
	}
	if d.Media != nil {
		usersH.SetBlobPurger(d.Media.RemoveLocalBlob)
	}

	keysH := keys.NewHandler(d.Pool, d.Limiter)
	convH := conversations.NewHandler(d.Pool)
	convH.SetLimiter(d.Limiter)
	billingH := billing.NewHandler(d.Pool, d.Cfg.PlayPackageName, d.Cfg.PlayCredsFile != "")

	// WebSocket endpoint authenticates via Authorization: Bearer header only (SEC-10).
	r.Get("/v1/ws", d.Hub.HandleWS)

	// Signed blob endpoints (self-authenticated by HMAC + expiration).
	if d.Cfg.StorageDriver == "local" {
		r.Put("/v1/media/blob/{objectKey}", d.Media.PutBlobLocal)
		r.Get("/v1/media/blob/{objectKey}", d.Media.GetBlobLocal)
	}

	// Google Play Real-time Developer Notifications webhook (ready for Pub/Sub push).
	r.Post("/v1/billing/play/rtdn", billingH.HandlePlayRTDN)

	r.Route("/v1/auth", func(ar chi.Router) {
		ar.Post("/register", authH.Register)
		ar.Post("/login", authH.Login)
		ar.Post("/totp/verify", authH.VerifyTOTPChallenge)
		ar.Post("/refresh", authH.Refresh)
		ar.Post("/email/verify/confirm", authH.ConfirmEmailVerify)
		ar.Post("/password/reset/request", authH.RequestPasswordReset)
		ar.Post("/password/reset/confirm", authH.ConfirmPasswordReset)
		ar.Post("/qr/start", authH.StartQRLogin)
		ar.Get("/qr/status", authH.PollQRLogin)
	})

	r.Group(func(pr chi.Router) {
		pr.Use(auth.Middleware(d.Cfg.JWTPublicKey, validator))

		pr.Post("/v1/auth/logout", authH.Logout)
		pr.Post("/v1/auth/logout-all", authH.LogoutAll)
		pr.Post("/v1/auth/password/change", authH.ChangePassword)
		pr.Post("/v1/auth/email/verify/request", authH.RequestEmailVerify)
		pr.Post("/v1/auth/totp/setup", authH.SetupTOTP)
		pr.Post("/v1/auth/totp/enable", authH.EnableTOTP)
		pr.Post("/v1/auth/totp/disable", authH.DisableTOTP)
		pr.Get("/v1/auth/sessions", authH.ListSessions)
		pr.Delete("/v1/auth/sessions/{deviceId}", authH.RevokeSession)
		pr.Post("/v1/auth/qr/preview", authH.PreviewQRLogin)
		pr.Post("/v1/auth/qr/approve", authH.ApproveQRLogin)
		pr.Put("/v1/devices/fcm", authH.RegisterFCMToken)

		pr.Get("/v1/me", usersH.GetMe)
		pr.Patch("/v1/me", usersH.UpdateMe)
		pr.Delete("/v1/me", usersH.DeleteMe)

		pr.Post("/v1/reports", usersH.CreateReport)

		pr.Get("/v1/users/search", usersH.Search)
		pr.Get("/v1/users/{userId}", usersH.GetUserProfile)
		pr.Get("/v1/friends", usersH.ListFriends)
		pr.Post("/v1/friends/{userId}/request", usersH.SendFriendRequest)
		pr.Post("/v1/friends/{userId}/accept", usersH.AcceptFriendRequest)
		pr.Delete("/v1/friends/{userId}", usersH.RemoveOrDeclineFriend)
		pr.Post("/v1/friends/{userId}/block", usersH.BlockUser)
		pr.Delete("/v1/friends/{userId}/block", usersH.UnblockUser)

		pr.Put("/v1/keys/bundle", keysH.UploadBundle)
		pr.Get("/v1/keys/status", keysH.GetKeyStatus)
		pr.Get("/v1/keys/{userId}", keysH.FetchUserBundles)

		pr.Get("/v1/conversations", convH.List)
		pr.Post("/v1/conversations/dm", convH.CreateDM)
		pr.Post("/v1/conversations/group", convH.CreateGroup)
		pr.Patch("/v1/conversations/{id}/theme", convH.UpdateTheme)
		pr.Patch("/v1/conversations/{id}/mute", convH.UpdateMute)
		pr.Post("/v1/conversations/{id}/members", convH.AddMember)
		pr.Delete("/v1/conversations/{id}/members/{userId}", convH.RemoveMember)
		pr.Get("/v1/conversations/{id}/devices", convH.ListDevices)
		pr.Get("/v1/conversations/{id}/messages", d.Msgs.HandleSyncREST)
		pr.Get("/v1/conversations/{id}/reactions", d.Msgs.HandleReactionsBackfill)

		pr.Post("/v1/media/upload", d.Media.CreateUpload)
		pr.Get("/v1/media/{objectKey}/download", d.Media.GetDownloadURL)

		pr.Get("/v1/calls/history", handleCallHistory(d.Pool))

		pr.Get("/v1/billing/entitlements", billingH.GetEntitlements)
		pr.Post("/v1/billing/play/verify", billingH.VerifyPlayPurchase)
	})

	return r
}

func handleCallHistory(pool *pgxpool.Pool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims, _ := auth.ClaimsFromContext(r.Context())
		rows, err := pool.Query(r.Context(), `
			SELECT id, conversation_id,
			       COALESCE(caller_id::text, ''), COALESCE(callee_id::text, ''),
			       media_kind, outcome, started_at, answered_at, ended_at
			FROM call_logs
			WHERE caller_id = $1 OR callee_id = $1
			ORDER BY started_at DESC LIMIT 50
		`, claims.Subject)
		if err != nil {
			httputil.WriteError(w, http.StatusInternalServerError, "db_error", "failed to load call logs")
			return
		}
		defer rows.Close()
		type logItem struct {
			ID             string `json:"id"`
			ConversationID string `json:"conversation_id"`
			CallerID       string `json:"caller_id"`
			CalleeID       string `json:"callee_id"`
			MediaKind      int    `json:"media_kind"`
			Outcome        int    `json:"outcome"`
			StartedMs      int64  `json:"started_ms"`
			AnsweredMs     int64  `json:"answered_ms,omitempty"`
			EndedMs        int64  `json:"ended_ms,omitempty"`
		}
		items := make([]logItem, 0)
		for rows.Next() {
			var it logItem
			var s time.Time
			var a, e *time.Time
			if err := rows.Scan(&it.ID, &it.ConversationID, &it.CallerID, &it.CalleeID, &it.MediaKind, &it.Outcome, &s, &a, &e); err != nil {
				continue
			}
			it.StartedMs = s.UnixMilli()
			if a != nil {
				it.AnsweredMs = a.UnixMilli()
			}
			if e != nil {
				it.EndedMs = e.UnixMilli()
			}
			items = append(items, it)
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{"calls": items})
	}
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func metricsMiddleware(m *observability.Metrics) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
			next.ServeHTTP(ww, r)
			route := chi.RouteContext(r.Context()).RoutePattern()
			if route == "" {
				route = "unknown"
			}
			m.HTTPDuration.WithLabelValues(r.Method, route, strconv.Itoa(ww.Status())).Observe(time.Since(start).Seconds())
		})
	}
}
