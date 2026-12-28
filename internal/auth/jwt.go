package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

var (
	ErrInvalidToken = errors.New("invalid or malformed token")
	ErrExpiredToken = errors.New("token expired")
)

type Claims struct {
	Subject   string `json:"sub"` // user UUID
	DeviceID  string `json:"did"` // device UUID
	SessionID string `json:"sid"` // session UUID
	Kind      string `json:"typ"` // "access" or "totp_challenge"
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
}

var eddsaHeaderB64 = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"JWT"}`))

func SignJWT(priv ed25519.PrivateKey, claims Claims, ttl time.Duration, now time.Time) (string, error) {
	claims.IssuedAt = now.Unix()
	claims.ExpiresAt = now.Add(ttl).Unix()
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	unsigned := eddsaHeaderB64 + "." + base64.RawURLEncoding.EncodeToString(payload)
	sig := ed25519.Sign(priv, []byte(unsigned))
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func VerifyJWT(pub ed25519.PublicKey, token string, expectedKind string, now time.Time) (Claims, error) {
	var zero Claims
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return zero, ErrInvalidToken
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return zero, ErrInvalidToken
	}
	var hdr struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerRaw, &hdr); err != nil || hdr.Alg != "EdDSA" || hdr.Typ != "JWT" {
		return zero, ErrInvalidToken
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return zero, ErrInvalidToken
	}
	unsigned := parts[0] + "." + parts[1]
	if !ed25519.Verify(pub, []byte(unsigned), sig) {
		return zero, ErrInvalidToken
	}
	payloadRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return zero, ErrInvalidToken
	}
	var claims Claims
	if err := json.Unmarshal(payloadRaw, &claims); err != nil {
		return zero, ErrInvalidToken
	}
	if claims.Kind != expectedKind || claims.Subject == "" {
		return zero, ErrInvalidToken
	}
	if now.Unix() >= claims.ExpiresAt {
		return zero, ErrExpiredToken
	}
	return claims, nil
}

func GenerateRefreshToken() (raw string, hash []byte, err error) {
	buf := make([]byte, 32)
	if _, err = rand.Read(buf); err != nil {
		return "", nil, err
	}
	raw = base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(raw))
	return raw, sum[:], nil
}

func HashRefreshToken(raw string) []byte {
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}
