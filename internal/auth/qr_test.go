package auth

import (
	"strings"
	"testing"
	"time"
)

func TestGenerateAndNormalizePairingCode(t *testing.T) {
	code, err := generatePairingCode()
	if err != nil {
		t.Fatalf("generatePairingCode failed: %v", err)
	}
	if len(code) != 9 || code[4] != '-' {
		t.Fatalf("expected XXXX-XXXX format, got %q", code)
	}
	norm := normalizePairingCode(" " + strings.ToLower(strings.ReplaceAll(code, "-", " ")) + " ")
	if norm != code {
		t.Fatalf("expected %q, got %q", code, norm)
	}
	if got := normalizePairingCode("INVALID!"); got != "" {
		t.Fatalf("expected empty for invalid code, got %q", got)
	}
}

func TestParseBrowserLabel(t *testing.T) {
	cases := []struct {
		ua   string
		want string
	}{
		{"Mozilla/5.0 (X11; CrOS x86_64) AppleWebKit/537.36 Chrome/161.0.0.0 Safari/537.36", "Chrome · ChromeOS"},
		{"Mozilla/5.0 (Linux; Android 15) Chrome/131.0.0.0 Mobile Safari/537.36", "Chrome · Android"},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 Version/17.0 Safari/605.1.15", "Safari · macOS"},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) rv:132.0 Firefox/132.0", "Firefox · Windows"},
		{"Mozilla/5.0 (Windows NT 10.0) Chrome/131.0 Edg/131.0", "Edge · Windows"},
	}
	for _, tc := range cases {
		if got := parseBrowserLabel(tc.ua); got != tc.want {
			t.Fatalf("ua=%q: got %q, want %q", tc.ua, got, tc.want)
		}
	}
}

func TestBuildQRSVG(t *testing.T) {
	svg, err := buildQRSVG("https://still.publicvm.com/web/approve?c=11111111-1111-1111-1111-111111111111&s=testsecret123")
	if err != nil {
		t.Fatalf("buildQRSVG failed: %v", err)
	}
	if !strings.HasPrefix(svg, "<svg ") || !strings.Contains(svg, "</svg>") || !strings.Contains(svg, "<path ") {
		t.Fatalf("unexpected SVG output: %s", svg[:min(len(svg), 120)])
	}
}

func TestCapSessionTTLs_StrictlyEnforces3Hours(t *testing.T) {
	now := time.Now()
	hardExp := now.Add(45 * time.Second)
	nextRefresh, nextAccess, ok := capSessionTTLs(now, 30*24*time.Hour, 15*time.Minute, &hardExp, "web")
	if !ok {
		t.Fatal("expected valid remaining window")
	}
	if nextRefresh.After(hardExp) {
		t.Fatalf("refresh expiry %v exceeded hard cap %v", nextRefresh, hardExp)
	}
	if nextAccess > 45*time.Second || nextAccess < 43*time.Second {
		t.Fatalf("expected access TTL capped near 45s, got %v", nextAccess)
	}

	expired := now.Add(-1 * time.Second)
	if _, _, ok := capSessionTTLs(now, 30*24*time.Hour, 15*time.Minute, &expired, "web"); ok {
		t.Fatal("expected expired hard cap to be rejected")
	}
}

func TestQRExpiredReasonAndChallengeTTL(t *testing.T) {
	if qrChallengeTTL < 2*time.Minute {
		t.Fatalf("expected QR challenge TTL >= 2m, got %v", qrChallengeTTL)
	}
	cases := []struct {
		found      bool
		status     int
		pastExpiry bool
		want       string
	}{
		{false, 0, false, "not_found"},
		{true, qrStatusClaimed, false, "claimed"},
		{true, qrStatusExpired, false, "ttl_expired"},
		{true, qrStatusPending, true, "ttl_expired"},
		{true, qrStatusApproved, false, "expired"},
	}
	for _, tc := range cases {
		if got := qrExpiredReason(tc.found, tc.status, tc.pastExpiry); got != tc.want {
			t.Fatalf("qrExpiredReason(%v,%d,%v)=%q, want %q", tc.found, tc.status, tc.pastExpiry, got, tc.want)
		}
	}
}
