package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argonMemory  uint32 = 64 * 1024 // 64 MiB
	argonTime    uint32 = 3
	argonThreads uint8  = 4
	argonSaltLen        = 16
	argonKeyLen  uint32 = 32
)

var (
	ErrInvalidPasswordHash = errors.New("invalid password hash format")
	ErrWeakPassword        = errors.New("password must be at least 10 characters")
)

func HashPassword(password string) (string, error) {
	if len(password) < 10 {
		return "", ErrWeakPassword
	}
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	return hashWithParams(password, salt, argonMemory, argonTime, argonThreads, argonKeyLen), nil
}

// HashCode hashes short high-entropy secrets like TOTP recovery codes.
func HashCode(code string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	return hashWithParams(strings.ToUpper(strings.TrimSpace(code)), salt, argonMemory, argonTime, argonThreads, argonKeyLen), nil
}

func hashWithParams(secret string, salt []byte, mem, timeCost uint32, threads uint8, keyLen uint32) string {
	hash := argon2.IDKey([]byte(secret), salt, timeCost, mem, threads, keyLen)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, mem, timeCost, threads, b64Salt, b64Hash)
}

func VerifyPassword(password, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, ErrInvalidPasswordHash
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, ErrInvalidPasswordHash
	}
	var mem, timeCost uint32
	var threads uint8
	for _, kv := range strings.Split(parts[3], ",") {
		pair := strings.SplitN(kv, "=", 2)
		if len(pair) != 2 {
			return false, ErrInvalidPasswordHash
		}
		val, err := strconv.ParseUint(pair[1], 10, 32)
		if err != nil {
			return false, ErrInvalidPasswordHash
		}
		switch pair[0] {
		case "m":
			mem = uint32(val)
		case "t":
			timeCost = uint32(val)
		case "p":
			threads = uint8(val)
		default:
			return false, ErrInvalidPasswordHash
		}
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, ErrInvalidPasswordHash
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expected) == 0 {
		return false, ErrInvalidPasswordHash
	}
	computed := argon2.IDKey([]byte(password), salt, timeCost, mem, threads, uint32(len(expected)))
	return subtle.ConstantTimeCompare(computed, expected) == 1, nil
}
