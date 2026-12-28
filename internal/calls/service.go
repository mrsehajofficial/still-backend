package calls

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	stillv1 "github.com/stillapp/still/backend/gen/still/v1"
)

type Service struct {
	pool         *pgxpool.Pool
	rdb          *redis.Client
	turnURLs     []string
	turnSecret   string
	turnCredTTL  time.Duration
}

func NewService(pool *pgxpool.Pool, rdb *redis.Client, turnURLs []string, turnSecret string, ttl time.Duration) *Service {
	return &Service{
		pool:        pool,
		rdb:         rdb,
		turnURLs:    turnURLs,
		turnSecret:  turnSecret,
		turnCredTTL: ttl,
	}
}

// GenerateTURNCredentials issues Coturn use-auth-secret HMAC-SHA1 time-limited credentials.
func (s *Service) GenerateTURNCredentials(userID string, now time.Time) []*stillv1.IceServer {
	exp := now.Add(s.turnCredTTL).Unix()
	username := fmt.Sprintf("%d:%s", exp, userID)
	mac := hmac.New(sha1.New, []byte(s.turnSecret))
	mac.Write([]byte(username))
	cred := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return []*stillv1.IceServer{{
		Urls:       s.turnURLs,
		Username:   username,
		Credential: cred,
		TtlSeconds: int64(s.turnCredTTL.Seconds()),
	}}
}

// ClaimAnswer guarantees only the first callee device answering a call wins the race.
func (s *Service) ClaimAnswer(ctx context.Context, callID, deviceID string) (bool, error) {
	if s.rdb == nil {
		return true, nil
	}
	key := "call:answered:" + callID
	ok, err := s.rdb.SetNX(ctx, key, deviceID, 4*time.Hour).Result()
	return ok, err
}

func (s *Service) RecordStart(ctx context.Context, callID, convID, callerID, calleeID string, kind stillv1.CallMediaKind) {
	if s.pool == nil {
		return
	}
	mk := 1
	if kind == stillv1.CallMediaKind_CALL_MEDIA_KIND_VIDEO {
		mk = 2
	}
	_, _ = s.pool.Exec(ctx, `
		INSERT INTO call_logs (id, conversation_id, caller_id, callee_id, media_kind, outcome)
		VALUES ($1, $2, $3, $4, $5, 2)
		ON CONFLICT (id) DO NOTHING
	`, callID, convID, callerID, calleeID, mk)
}

func (s *Service) RecordAnswered(ctx context.Context, callID string) {
	if s.pool == nil {
		return
	}
	_, _ = s.pool.Exec(ctx, `UPDATE call_logs SET answered_at = now(), outcome = 1 WHERE id = $1`, callID)
}

func (s *Service) RecordEnd(ctx context.Context, callID string, reason stillv1.CallEndReason) {
	if s.pool == nil {
		return
	}
	outcome := 1
	switch reason {
	case stillv1.CallEndReason_CALL_END_REASON_DECLINED:
		outcome = 3
	case stillv1.CallEndReason_CALL_END_REASON_BUSY:
		outcome = 4
	case stillv1.CallEndReason_CALL_END_REASON_NETWORK_FAILED:
		outcome = 5
	case stillv1.CallEndReason_CALL_END_REASON_MISSED, stillv1.CallEndReason_CALL_END_REASON_CANCELLED:
		outcome = 2
	}
	_, _ = s.pool.Exec(ctx, `
		UPDATE call_logs
		SET ended_at = now(), outcome = CASE WHEN answered_at IS NOT NULL THEN 1 ELSE $2 END
		WHERE id = $1
	`, callID, outcome)
}
