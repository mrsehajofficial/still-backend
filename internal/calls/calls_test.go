package calls

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestGenerateTURNCredentialsMatchesCoturnHMAC(t *testing.T) {
	secret := "super-secret-turn-key"
	svc := NewService(nil, nil, []string{"turn:turn.still.app:3478"}, secret, 12*time.Hour)
	now := time.Unix(1735000000, 0)
	servers := svc.GenerateTURNCredentials("user-42", now)
	if len(servers) != 1 {
		t.Fatalf("expected 1 ice server, got %d", len(servers))
	}
	mac := hmac.New(sha1.New, []byte(secret))
	mac.Write([]byte(servers[0].Username))
	expected := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if servers[0].Credential != expected {
		t.Fatalf("credential mismatch: got %q want %q", servers[0].Credential, expected)
	}
	if servers[0].TtlSeconds != 43200 {
		t.Fatalf("unexpected TTL: %d", servers[0].TtlSeconds)
	}
}

func TestClaimAnswerOnlyFirstDeviceWins(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = rdb.Close() }()

	svc := NewService(nil, rdb, nil, "sec", time.Hour)
	won1, err := svc.ClaimAnswer(t.Context(), "call-1", "dev-a")
	if err != nil || !won1 {
		t.Fatalf("expected dev-a to win: won=%v err=%v", won1, err)
	}
	won2, err := svc.ClaimAnswer(t.Context(), "call-1", "dev-b")
	if err != nil || won2 {
		t.Fatalf("expected dev-b to lose race: won=%v err=%v", won2, err)
	}
}
