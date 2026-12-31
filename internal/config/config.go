package config

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Addr             string
	MetricsAddr      string
	DevMode          bool
	DatabaseURL      string
	RedisAddr        string
	RedisPassword    string
	PublicBaseURL    string
	AllowedOrigins   []string
	JWTPrivateKey    ed25519.PrivateKey
	JWTPublicKey     ed25519.PublicKey
	TOTPEncKey       []byte // 32 bytes AES-256-GCM
	BlobSigningKey   []byte // 32 bytes HMAC-SHA256
	StorageDriver    string // "local" or "s3"
	LocalBlobDir     string
	S3Endpoint       string
	S3PublicEndpoint string
	S3Bucket         string
	S3Region         string
	S3AccessKey      string
	S3SecretKey      string
	MaxUploadBytes   int64
	TURNURLs         []string
	TURNSharedSecret string
	TURNCredTTL      time.Duration
	FCMProjectID     string
	FCMCredsJSON     string
	FCMCredsFile     string
	MailCoreAPIURL           string
	MailCoreAPIKey           string
	MailCoreFrom             string
	OTPHMACSecret            []byte
	RequireEmailVerification bool
	SMTPHost                 string
	SMTPPort                 string
	SMTPUser                 string
	SMTPPass                 string
	SMTPFrom                 string
	PlayPackageName  string
	PlayCredsFile    string
	AccessTokenTTL   time.Duration
	RefreshTokenTTL  time.Duration
}

func Load() (*Config, error) {
	devMode := strings.EqualFold(os.Getenv("STILL_DEV_MODE"), "true")
	cfg := &Config{
		Addr:             envOr("STILL_ADDR", ":8080"),
		MetricsAddr:      envOr("STILL_METRICS_ADDR", ":9090"),
		DevMode:          devMode,
		DatabaseURL:      envOr("STILL_DATABASE_URL", ""),
		RedisAddr:        envOr("STILL_REDIS_ADDR", "127.0.0.1:6379"),
		RedisPassword:    os.Getenv("STILL_REDIS_PASSWORD"),
		PublicBaseURL:    strings.TrimRight(envOr("STILL_PUBLIC_BASE_URL", "http://127.0.0.1:8080"), "/"),
		AllowedOrigins:   splitCSV(os.Getenv("STILL_ALLOWED_ORIGINS")),
		StorageDriver:    strings.ToLower(envOr("STILL_STORAGE_DRIVER", "local")),
		LocalBlobDir:     envOr("STILL_LOCAL_BLOB_DIR", "./data/blobs"),
		S3Endpoint:       os.Getenv("STILL_S3_ENDPOINT"),
		S3PublicEndpoint: os.Getenv("STILL_S3_PUBLIC_ENDPOINT"),
		S3Bucket:         envOr("STILL_S3_BUCKET", "still-blobs"),
		S3Region:         envOr("STILL_S3_REGION", "us-east-1"),
		S3AccessKey:      os.Getenv("STILL_S3_ACCESS_KEY"),
		S3SecretKey:      os.Getenv("STILL_S3_SECRET_KEY"),
		MaxUploadBytes:   envInt64("STILL_MAX_UPLOAD_BYTES", 100<<20), // 100 MiB
		TURNURLs:         splitCSV(envOr("STILL_TURN_URLS", "stun:stun.l.google.com:19302")),
		TURNSharedSecret: os.Getenv("STILL_TURN_SHARED_SECRET"),
		TURNCredTTL:      12 * time.Hour,
		FCMProjectID:     os.Getenv("STILL_FCM_PROJECT_ID"),
		FCMCredsJSON:     os.Getenv("STILL_FCM_CREDENTIALS_JSON"),
		FCMCredsFile:     os.Getenv("STILL_FCM_CREDENTIALS_FILE"),
		MailCoreAPIURL: envOrAny([]string{"STILL_MAILCORE_API_URL", "MAILCORE_API_URL"}, "https://mail.still.publicvm.com/api/v1/send"),
		MailCoreAPIKey: envOrAny([]string{"STILL_MAILCORE_API_KEY", "MAILCORE_API_KEY"}, ""),
		MailCoreFrom:   envOrAny([]string{"STILL_MAILCORE_FROM", "MAILCORE_FROM"}, "verify@still.publicvm.com"),
		SMTPHost:       os.Getenv("STILL_SMTP_HOST"),
		SMTPPort:       envOr("STILL_SMTP_PORT", "587"),
		SMTPUser:       os.Getenv("STILL_SMTP_USER"),
		SMTPPass:       os.Getenv("STILL_SMTP_PASS"),
		SMTPFrom:       os.Getenv("STILL_SMTP_FROM"),
		PlayPackageName:  envOr("STILL_PLAY_PACKAGE_NAME", "com.still.app"),
		PlayCredsFile:    os.Getenv("STILL_PLAY_CREDENTIALS_FILE"),
		AccessTokenTTL:   15 * time.Minute,
		RefreshTokenTTL:  30 * 24 * time.Hour,
	}

	if cfg.DatabaseURL == "" {
		return nil, errors.New("STILL_DATABASE_URL is required")
	}

	jwtKeyRaw := os.Getenv("STILL_JWT_PRIVATE_KEY_B64")
	if jwtKeyRaw == "" {
		if !devMode {
			return nil, errors.New("STILL_JWT_PRIVATE_KEY_B64 is required outside dev mode")
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		cfg.JWTPrivateKey = priv
		cfg.JWTPublicKey = pub
	} else {
		raw, err := base64.StdEncoding.DecodeString(jwtKeyRaw)
		if err != nil {
			return nil, fmt.Errorf("decode STILL_JWT_PRIVATE_KEY_B64: %w", err)
		}
		switch len(raw) {
		case ed25519.SeedSize:
			priv := ed25519.NewKeyFromSeed(raw)
			cfg.JWTPrivateKey = priv
			cfg.JWTPublicKey = priv.Public().(ed25519.PublicKey)
		case ed25519.PrivateKeySize:
			priv := ed25519.PrivateKey(raw)
			cfg.JWTPrivateKey = priv
			cfg.JWTPublicKey = priv.Public().(ed25519.PublicKey)
		default:
			return nil, fmt.Errorf("STILL_JWT_PRIVATE_KEY_B64 must decode to 32 or 64 bytes, got %d", len(raw))
		}
	}

	var err error
	cfg.TOTPEncKey, err = loadKey32("STILL_TOTP_ENC_KEY_B64", devMode)
	if err != nil {
		return nil, err
	}
	cfg.BlobSigningKey, err = loadKey32("STILL_BLOB_SIGNING_KEY_B64", devMode)
	if err != nil {
		return nil, err
	}

	if cfg.TURNSharedSecret == "" {
		if !devMode {
			return nil, errors.New("STILL_TURN_SHARED_SECRET is required outside dev mode")
		}
		cfg.TURNSharedSecret = "dev-only-turn-secret"
	}

	if rawOTP := envOrAny([]string{"STILL_OTP_HMAC_SECRET", "OTP_HMAC_SECRET"}, ""); rawOTP != "" {
		cfg.OTPHMACSecret = []byte(rawOTP)
	} else {
		mac := hmac.New(sha256.New, cfg.TOTPEncKey)
		mac.Write([]byte("still-email-otp-v1"))
		cfg.OTPHMACSecret = mac.Sum(nil)
	}

	reqVerifyEnv := strings.ToLower(strings.TrimSpace(os.Getenv("STILL_REQUIRE_EMAIL_VERIFICATION")))
	switch reqVerifyEnv {
	case "true", "1", "yes":
		cfg.RequireEmailVerification = true
	case "false", "0", "no":
		cfg.RequireEmailVerification = false
	default:
		// Auto-enable email OTP verification once MailCore or SMTP is configured.
		cfg.RequireEmailVerification = cfg.MailCoreAPIKey != "" || (cfg.SMTPHost != "" && cfg.SMTPFrom != "")
	}

	return cfg, nil
}

func loadKey32(envName string, devMode bool) ([]byte, error) {
	v := os.Getenv(envName)
	if v == "" {
		if !devMode {
			return nil, fmt.Errorf("%s is required outside dev mode", envName)
		}
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		return key, nil
	}
	raw, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(raw) != 32 {
		return nil, fmt.Errorf("%s must be base64 encoding of 32 bytes", envName)
	}
	return raw, nil
}

func envOr(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fallback
}

func envOrAny(keys []string, fallback string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return fallback
}

func envInt64(k string, fallback int64) int64 {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return fallback
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

func splitCSV(v string) []string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
