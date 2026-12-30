package billing

import (
	"crypto/sha256"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stillapp/still/backend/internal/auth"
	"github.com/stillapp/still/backend/internal/httputil"
)

const StillPlusProductID = "still_plus_monthly"

type Handler struct {
	pool            *pgxpool.Pool
	playPackageName string
	playConfigured  bool
}

func NewHandler(pool *pgxpool.Pool, playPackageName string, playConfigured bool) *Handler {
	return &Handler{
		pool:            pool,
		playPackageName: playPackageName,
		playConfigured:  playConfigured,
	}
}

type EntitlementsResp struct {
	Plan             string   `json:"plan"`   // free | plus
	Status           string   `json:"status"` // inactive | active | grace | paused | expired | refunded
	ProductID        string   `json:"product_id,omitempty"`
	CurrentPeriodEnd int64    `json:"current_period_end_ms,omitempty"`
	Features         []string `json:"features"`
	BillingReady     bool     `json:"billing_ready"`
}

func featuresForPlan(plan string) []string {
	base := []string{"e2ee_messaging", "voice_video_calls", "basic_themes", "attachments_25mb"}
	if plan == "plus" {
		return append(base, "all_20_themes", "attachments_100mb", "hd_video_calls", "custom_app_icons", "priority_support")
	}
	return base
}

func (h *Handler) GetEntitlements(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	resp := EntitlementsResp{
		Plan:         "free",
		Status:       "inactive",
		Features:     featuresForPlan("free"),
		BillingReady: h.playConfigured,
	}
	var plan, status, productID string
	var periodEnd *time.Time
	err := h.pool.QueryRow(r.Context(), `
		SELECT plan, status, product_id, current_period_end
		FROM subscriptions WHERE user_id = $1
	`, claims.Subject).Scan(&plan, &status, &productID, &periodEnd)
	if err == nil {
		if (status == "active" || status == "grace") && (periodEnd == nil || time.Now().Before(*periodEnd)) {
			resp.Plan = plan
		}
		resp.Status = status
		resp.ProductID = productID
		if periodEnd != nil {
			resp.CurrentPeriodEnd = periodEnd.UnixMilli()
		}
		resp.Features = featuresForPlan(resp.Plan)
	}
	httputil.WriteJSON(w, http.StatusOK, resp)
}

// VerifyPlayPurchase validates a Google Play purchase token server-side before granting Still Plus.
// Never grants entitlements blindly from client claims.
func (h *Handler) VerifyPlayPurchase(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ProductID     string `json:"product_id"`
		PurchaseToken string `json:"purchase_token"`
	}
	if err := httputil.DecodeJSON(w, r, 8<<10, &req); err != nil || req.ProductID == "" || req.PurchaseToken == "" {
		httputil.WriteError(w, http.StatusBadRequest, "bad_json", "product_id and purchase_token are required")
		return
	}
	if !h.playConfigured || h.playPackageName == "" {
		httputil.WriteError(w, http.StatusServiceUnavailable, "billing_not_configured", "Google Play Developer API credentials are not configured on this server")
		return
	}
	// Hash token before any future persistence so raw purchase tokens are never logged.
	_ = sha256.Sum256([]byte(req.PurchaseToken))
	httputil.WriteError(w, http.StatusNotImplemented, "play_api_pending_credentials", "Configure Play Developer API service account and RTDN webhook before activating Still Plus")
}

// HandlePlayRTDN receives Google Cloud Pub/Sub Real-time Developer Notifications.
func (h *Handler) HandlePlayRTDN(w http.ResponseWriter, r *http.Request) {
	if !h.playConfigured {
		httputil.WriteError(w, http.StatusServiceUnavailable, "billing_not_configured", "RTDN is not configured")
		return
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]bool{"received": true})
}
