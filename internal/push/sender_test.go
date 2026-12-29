package push

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestFCMSender_OAuthCacheSendAndInvalidTokenCleanup(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa: %v", err)
	}
	privBytes, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privBytes}))

	var oauthCalls atomic.Int32
	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oauthCalls.Add(1)
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), "urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer") {
			t.Errorf("unexpected grant_type body: %s", string(body))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"tok_abc","expires_in":3600}`))
	}))
	defer oauthSrv.Close()

	var fcmCalls atomic.Int32
	fcmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fcmCalls.Add(1)
		if r.URL.Path != "/v1/projects/still-c66ad/messages:send" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer tok_abc" {
			t.Errorf("missing bearer auth: %s", r.Header.Get("Authorization"))
		}
		var payload map[string]map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		if payload["message"]["token"] == "dead_tok" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"status":"NOT_FOUND","details":[{"errorCode":"UNREGISTERED"}]}}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"name":"projects/still-c66ad/messages/1"}`))
	}))
	defer fcmSrv.Close()

	creds, _ := json.Marshal(map[string]string{
		"project_id":   "still-c66ad",
		"client_email": "fcm@still-c66ad.iam.gserviceaccount.com",
		"private_key":  privPEM,
		"token_uri":    oauthSrv.URL,
	})
	var removedToken string
	sender, err := NewFCMSender("", creds, slog.New(slog.NewTextHandler(io.Discard, nil)), func(tok string) {
		removedToken = tok
	})
	if err != nil {
		t.Fatalf("NewFCMSender: %v", err)
	}
	sender.fcmBaseURL = fcmSrv.URL

	err = sender.SendWakeup(context.Background(), []string{"live_tok", "dead_tok"}, map[string]string{
		"kind":            "call_invite",
		"conversation_id": "conv-1",
	})
	if err != nil {
		t.Fatalf("SendWakeup err: %v", err)
	}
	if err := sender.SendWakeup(context.Background(), []string{"live_tok"}, map[string]string{"kind": "message"}); err != nil {
		t.Fatalf("second SendWakeup err: %v", err)
	}
	if oauthCalls.Load() != 1 {
		t.Fatalf("expected 1 cached oauth call, got %d", oauthCalls.Load())
	}
	if fcmCalls.Load() != 3 {
		t.Fatalf("expected 3 fcm calls, got %d", fcmCalls.Load())
	}
	if removedToken != "dead_tok" {
		t.Fatalf("expected dead_tok cleanup callback, got %q", removedToken)
	}
}
