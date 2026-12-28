package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func TestPasswordHashVerifyAndWeakRejection(t *testing.T) {
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("expected weak password rejection")
	}
	hash, err := HashPassword("CorrectHorseBatteryStaple9!")
	if err != nil {
		t.Fatalf("hash failed: %v", err)
	}
	ok, err := VerifyPassword("CorrectHorseBatteryStaple9!", hash)
	if err != nil || !ok {
		t.Fatalf("expected valid password match, ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword("WrongPassword1234!", hash)
	if err != nil || ok {
		t.Fatalf("expected mismatch, ok=%v err=%v", ok, err)
	}
}

func TestJWTSignVerifyAndExpiration(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	tok, err := SignJWT(priv, Claims{
		Subject:   "user-1",
		DeviceID:  "dev-1",
		SessionID: "sess-1",
		Kind:      "access",
	}, 15*time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := VerifyJWT(pub, tok, "access", now.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("expected valid token: %v", err)
	}
	if claims.Subject != "user-1" || claims.DeviceID != "dev-1" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if _, err := VerifyJWT(pub, tok, "totp_challenge", now.Add(5*time.Minute)); err == nil {
		t.Fatal("expected kind mismatch error")
	}
	if _, err := VerifyJWT(pub, tok, "access", now.Add(16*time.Minute)); err != ErrExpiredToken {
		t.Fatalf("expected ErrExpiredToken, got %v", err)
	}
}

func TestTOTPAndSecretEncryption(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1735000000, 0)
	code, err := GenerateTOTPCode(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyTOTP(secret, code, now) {
		t.Fatal("expected current TOTP step valid")
	}
	if !VerifyTOTP(secret, code, now.Add(25*time.Second)) {
		t.Fatal("expected skew step valid")
	}
	if VerifyTOTP(secret, "000000", now.Add(120*time.Second)) && code != "000000" {
		t.Fatal("expected invalid code rejected")
	}

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	sealed, err := EncryptSecret(key, secret)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := DecryptSecret(key, sealed)
	if err != nil || opened != secret {
		t.Fatalf("decrypt mismatch: %v", err)
	}
	codes, err := GenerateRecoveryCodes(8)
	if err != nil || len(codes) != 8 {
		t.Fatalf("recovery codes invalid: %v len=%d", err, len(codes))
	}
}
