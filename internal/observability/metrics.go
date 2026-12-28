package observability

import (
	"log/slog"
	"os"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

type Metrics struct {
	WSConnections   prometheus.Gauge
	MessagesSent    prometheus.Counter
	MessageAckDur   prometheus.Histogram
	HTTPDuration    *prometheus.HistogramVec
	ActiveCalls     prometheus.Gauge
	RateLimitDenied *prometheus.CounterVec
}

func NewLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
}

func NewMetrics(reg prometheus.Registerer) *Metrics {
	f := promauto.With(reg)
	return &Metrics{
		WSConnections: f.NewGauge(prometheus.GaugeOpts{
			Name: "still_ws_connections_active",
			Help: "Number of active WebSocket connections on this node.",
		}),
		MessagesSent: f.NewCounter(prometheus.CounterOpts{
			Name: "still_messages_persisted_total",
			Help: "Total E2EE messages persisted to PostgreSQL.",
		}),
		MessageAckDur: f.NewHistogram(prometheus.HistogramOpts{
			Name:    "still_message_ack_duration_seconds",
			Help:    "Latency from WS send_message receipt to DB commit & ack.",
			Buckets: []float64{0.002, 0.005, 0.01, 0.02, 0.04, 0.06, 0.1, 0.25, 0.5, 1},
		}),
		HTTPDuration: f.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "still_http_request_duration_seconds",
			Help:    "HTTP request latency partitioned by route pattern and status.",
			Buckets: prometheus.DefBuckets,
		}, []string{"method", "route", "status"}),
		ActiveCalls: f.NewGauge(prometheus.GaugeOpts{
			Name: "still_calls_active",
			Help: "Number of currently active/ringing calls observed on this node.",
		}),
		RateLimitDenied: f.NewCounterVec(prometheus.CounterOpts{
			Name: "still_ratelimit_denied_total",
			Help: "Total requests denied by Redis sliding-window rate limiter.",
		}, []string{"bucket"}),
	}
}
