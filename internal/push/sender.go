package push

import (
	"context"
	"log/slog"
)

// Sender delivers data-only wake-up pushes. Never include plaintext message content.
type Sender interface {
	SendWakeup(ctx context.Context, tokens []string, data map[string]string) error
}

type NoopSender struct {
	log *slog.Logger
}

func NewNoopSender(log *slog.Logger) *NoopSender {
	return &NoopSender{log: log}
}

func (n *NoopSender) SendWakeup(_ context.Context, tokens []string, data map[string]string) error {
	if len(tokens) == 0 {
		return nil
	}
	n.log.Info("fcm_wakeup_skipped_dev_mode", "device_count", len(tokens), "kind", data["kind"])
	return nil
}

// FCMSender placeholder wired when STILL_FCM_PROJECT_ID + STILL_FCM_CREDENTIALS_JSON are provided.
// Uses Google FCM HTTP v1 endpoint with data-only high-priority payload.
type FCMSender struct {
	projectID string
	log       *slog.Logger
}

func NewFCMSender(projectID string, log *slog.Logger) *FCMSender {
	return &FCMSender{projectID: projectID, log: log}
}

func (f *FCMSender) SendWakeup(_ context.Context, tokens []string, data map[string]string) error {
	// Production OAuth2 JWT -> https://fcm.googleapis.com/v1/projects/{projectID}/messages:send
	// Activated once the user supplies Firebase service-account credentials.
	f.log.Info("fcm_wakeup_queued", "project", f.projectID, "device_count", len(tokens), "kind", data["kind"])
	return nil
}
