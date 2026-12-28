package realtime

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/coder/websocket"
	"github.com/redis/go-redis/v9"
	stillv1 "github.com/stillapp/still/backend/gen/still/v1"
	"github.com/stillapp/still/backend/internal/auth"
	"github.com/stillapp/still/backend/internal/observability"
	"google.golang.org/protobuf/proto"
)

func TestWebSocketPingPongAndPresence(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = rdb.Close() }()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hub := NewHub(nil, rdb, pub, nil, nil, nil, nil, observability.NewLogger())
	hub.Start(t.Context())
	defer hub.Stop()

	srv := httptest.NewServer(http.HandlerFunc(hub.HandleWS))
	defer srv.Close()

	tok, err := auth.SignJWT(priv, auth.Claims{
		Subject:   "user-a",
		DeviceID:  "dev-a",
		SessionID: "sess-a",
		Kind:      "access",
	}, time.Minute, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "?token=" + tok
	conn, _, err := websocket.Dial(t.Context(), wsURL, nil)
	if err != nil {
		t.Fatalf("ws dial failed: %v", err)
	}
	defer func() { _ = conn.Close(websocket.StatusNormalClosure, "done") }()

	raw, err := proto.Marshal(&stillv1.ClientFrame{
		ReqId:   77,
		Payload: &stillv1.ClientFrame_Ping{Ping: &stillv1.Ping{ClientTsMs: 123456}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Write(t.Context(), websocket.MessageBinary, raw); err != nil {
		t.Fatal(err)
	}
	_, respBytes, err := conn.Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var resp stillv1.ServerFrame
	if err := proto.Unmarshal(respBytes, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.ReqId != 77 || resp.GetPong() == nil || resp.GetPong().ClientTsMs != 123456 {
		t.Fatalf("unexpected pong: %+v", &resp)
	}
	if !hub.isUserOnline(t.Context(), "user-a") {
		t.Fatal("expected user-a online in hub + redis")
	}
}
