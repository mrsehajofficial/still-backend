package mailer

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestMailCoreSenderAcceptedAndPayload(t *testing.T) {
	var gotAuth string
	var gotBody struct {
		From    string   `json:"from"`
		To      []string `json:"to"`
		Subject string   `json:"subject"`
		Text    string   `json:"text"`
		HTML    string   `json:"html"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode body: %v", err)
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"status":"queued"}`))
	}))
	defer srv.Close()

	s := NewMailCoreSender(srv.URL, "mp_live_test_key", "verify@still.publicvm.com", nil)
	if !s.Enabled() {
		t.Fatal("expected sender enabled")
	}
	if err := s.SendRich("Alice@Example.com", "Your Still code", "Code: 123456", "<p>123456</p>"); err != nil {
		t.Fatalf("SendRich: %v", err)
	}
	if gotAuth != "Bearer mp_live_test_key" {
		t.Fatalf("unexpected auth header: %q", gotAuth)
	}
	if gotBody.From != "verify@still.publicvm.com" || len(gotBody.To) != 1 || gotBody.To[0] != "alice@example.com" {
		t.Fatalf("unexpected payload: %+v", gotBody)
	}
	if gotBody.HTML == "" || gotBody.Text == "" {
		t.Fatalf("expected both text and html bodies: %+v", gotBody)
	}
}

func TestMailCoreSenderRateLimitAndValidation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "45")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"rate_limited"}`))
	}))
	defer srv.Close()

	s := NewMailCoreSender(srv.URL, "mp_live_test_key", "verify@still.publicvm.com", nil)
	err := s.Send("user@example.com", "Test", "Body")
	var rl *MailRateLimitError
	if !errors.As(err, &rl) || rl.RetryAfter != 45*time.Second {
		t.Fatalf("expected 45s MailRateLimitError, got %v", err)
	}
	if err := s.Send("a@b.com\r\nBcc: evil@x.com", "Test", "Body"); err == nil {
		t.Fatal("expected CRLF recipient rejection")
	}
	if err := s.Send("a@b.com,c@d.com", "Test", "Body"); err == nil {
		t.Fatal("expected multi-recipient rejection")
	}
	if err := s.Send("a@b.com", "Bad\r\nSubject", "Body"); err == nil {
		t.Fatal("expected CRLF subject rejection")
	}
}
