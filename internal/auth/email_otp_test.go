package auth

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGenerateSixDigitOTPAndHMAC(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		code, err := generateSixDigitOTP()
		if err != nil {
			t.Fatalf("generateSixDigitOTP: %v", err)
		}
		if len(code) != 6 {
			t.Fatalf("expected 6 digits, got %q", code)
		}
		for _, ch := range code {
			if ch < '0' || ch > '9' {
				t.Fatalf("non-digit in OTP %q", code)
			}
		}
		seen[code] = true
	}
	if len(seen) < 10 {
		t.Fatalf("expected diverse random OTPs, got %d unique", len(seen))
	}

	h := &Handler{otpSecret: []byte("0123456789abcdef0123456789abcdef")}
	a := h.computeOTPHMAC("register_verify", "alice@example.com", "123456")
	b := h.computeOTPHMAC("register_verify", "bob@example.com", "123456")
	c := h.computeOTPHMAC("other_purpose", "alice@example.com", "123456")
	if bytes.Equal(a, b) || bytes.Equal(a, c) {
		t.Fatal("OTP HMAC must bind purpose and email")
	}
}

func TestValidateEmailInputAndSubnet(t *testing.T) {
	norm, err := validateEmailInput("  Alice@Example.COM ")
	if err != nil || norm != "alice@example.com" {
		t.Fatalf("expected normalized email, got %q err=%v", norm, err)
	}
	for _, bad := range []string{
		"bad@mailinator.com",
		"sub@foo.yopmail.com",
		"evil@example.com\r\nBcc: x@y.com",
		"a@b.com,c@d.com",
		strings.Repeat("a", 250) + "@example.com",
		"not-an-email",
	} {
		if _, err := validateEmailInput(bad); err == nil {
			t.Fatalf("expected rejection for %q", bad)
		}
	}
	if got := clientSubnet("203.0.113.42"); got != "203.0.113.0/24" {
		t.Fatalf("expected /24 subnet, got %q", got)
	}
	if got := clientSubnet("2001:db8:abcd:1234::5678"); got != "2001:db8:abcd:1234::/64" {
		t.Fatalf("expected /64 subnet, got %q", got)
	}
}

func TestRegisterHoneypotSilentlyDrops(t *testing.T) {
	h := &Handler{} // nil pool proves DB is never touched on honeypot hit
	req := httptest.NewRequest(http.MethodPost, "/v1/auth/register", strings.NewReader(
		`{"email":"bot@example.com","username":"botuser","display_name":"Bot","password":"StrongPassword!1","website":"https://spam.example"}`,
	))
	rec := httptest.NewRecorder()
	h.Register(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 silent honeypot drop, got %d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"verification_required":true`) {
		t.Fatalf("unexpected honeypot response: %s", rec.Body.String())
	}
}
