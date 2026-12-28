package media

import (
	"strconv"
	"testing"
	"time"
)

func TestObjectKeyValidationAndSignedURLs(t *testing.T) {
	if err := validateObjectKey("../evil.enc"); err == nil {
		t.Fatal("expected traversal rejection")
	}
	if err := validateObjectKey("not-a-uuid.enc"); err == nil {
		t.Fatal("expected non-uuid rejection")
	}
	validKey := "550e8400-e29b-41d4-a716-446655440000.enc"
	if err := validateObjectKey(validKey); err != nil {
		t.Fatalf("expected valid key: %v", err)
	}
	h := &Handler{signingKey: []byte("0123456789abcdef0123456789abcdef")}
	exp := time.Now().Add(time.Minute).Unix()
	sig := h.signURL("PUT", validKey, exp)
	expStr := strconv.FormatInt(exp, 10)
	if !h.verifySig("PUT", validKey, expStr, sig) {
		t.Fatal("expected valid signature")
	}
	if h.verifySig("GET", validKey, expStr, sig) {
		t.Fatal("expected method mismatch rejection")
	}
	expired := strconv.FormatInt(time.Now().Add(-time.Minute).Unix(), 10)
	if h.verifySig("PUT", validKey, expired, h.signURL("PUT", validKey, time.Now().Add(-time.Minute).Unix())) {
		t.Fatal("expected expired signature rejection")
	}
}
