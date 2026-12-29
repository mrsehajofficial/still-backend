package push

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultTokenURI = "https://oauth2.googleapis.com/token"
	fcmScope        = "https://www.googleapis.com/auth/firebase.messaging"
	defaultFCMBase  = "https://fcm.googleapis.com"
)

// Sender delivers data-only wake-up pushes. Never include plaintext message content.
type Sender interface {
	SendWakeup(ctx context.Context, tokens []string, data map[string]string) error
}

type NoopSender struct {
	log *slog.Logger
}

func NewNoopSender(log *slog.Logger) *NoopSender {
	return &NoopSender{log: log}
}

func (n *NoopSender) SendWakeup(_ context.Context, tokens []string, data map[string]string) error {
	if len(tokens) == 0 {
		return nil
	}
	n.log.Info("fcm_wakeup_skipped_dev_mode", "device_count", len(tokens), "kind", data["kind"])
	return nil
}

type serviceAccount struct {
	ProjectID   string `json:"project_id"`
	ClientEmail string `json:"client_email"`
	PrivateKey  string `json:"private_key"`
	TokenURI    string `json:"token_uri"`
}

// FCMSender delivers high-priority data-only wake-up messages via Firebase Cloud Messaging HTTP v1
// using pure-stdlib RS256 OAuth2 service-account assertions (zero heavy external SDK bloat).
type FCMSender struct {
	projectID      string
	clientEmail    string
	privateKey     *rsa.PrivateKey
	tokenURI       string
	fcmBaseURL     string
	httpClient     *http.Client
	log            *slog.Logger
	onInvalidToken func(token string)

	mu          sync.Mutex
	cachedToken string
	tokenExpiry time.Time
}

func NewFCMSender(projectID string, credsJSON []byte, log *slog.Logger, onInvalidToken func(token string)) (*FCMSender, error) {
	var sa serviceAccount
	if err := json.Unmarshal(credsJSON, &sa); err != nil {
		return nil, fmt.Errorf("parse FCM service account JSON: %w", err)
	}
	if strings.TrimSpace(projectID) == "" {
		projectID = strings.TrimSpace(sa.ProjectID)
	}
	if projectID == "" {
		return nil, errors.New("FCM project_id is required")
	}
	if strings.TrimSpace(sa.ClientEmail) == "" || strings.TrimSpace(sa.PrivateKey) == "" {
		return nil, errors.New("FCM service account missing client_email or private_key")
	}
	block, _ := pem.Decode([]byte(sa.PrivateKey))
	if block == nil {
		return nil, errors.New("decode FCM private_key PEM failed")
	}
	var rsaKey *rsa.PrivateKey
	if pk, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		k, ok := pk.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("FCM private_key is not RSA")
		}
		rsaKey = k
	} else if pk1, err1 := x509.ParsePKCS1PrivateKey(block.Bytes); err1 == nil {
		rsaKey = pk1
	} else {
		return nil, fmt.Errorf("parse FCM RSA private_key: %w", err)
	}
	tokURI := strings.TrimSpace(sa.TokenURI)
	if tokURI == "" {
		tokURI = defaultTokenURI
	}
	return &FCMSender{
		projectID:      projectID,
		clientEmail:    sa.ClientEmail,
		privateKey:     rsaKey,
		tokenURI:       tokURI,
		fcmBaseURL:     defaultFCMBase,
		httpClient:     &http.Client{Timeout: 10 * time.Second},
		log:            log,
		onInvalidToken: onInvalidToken,
	}, nil
}

func (f *FCMSender) SendWakeup(ctx context.Context, tokens []string, data map[string]string) error {
	if len(tokens) == 0 {
		return nil
	}
	accessToken, err := f.getAccessToken(ctx)
	if err != nil {
		f.log.Error("fcm_oauth_failed", "err", err)
		return err
	}
	ttl := "86400s"
	if data["kind"] == "call_invite" {
		ttl = "60s"
	}
	endpoint := fmt.Sprintf("%s/v1/projects/%s/messages:send", strings.TrimRight(f.fcmBaseURL, "/"), f.projectID)
	var lastErr error
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		body, err := json.Marshal(map[string]any{
			"message": map[string]any{
				"token": tok,
				"data":  data,
				"android": map[string]any{
					"priority": "high",
					"ttl":      ttl,
				},
			},
		})
		if err != nil {
			lastErr = err
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Authorization", "Bearer "+accessToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := f.httpClient.Do(req)
		if err != nil {
			lastErr = err
			f.log.Warn("fcm_send_request_failed", "kind", data["kind"], "err", err)
			continue
		}
		respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			continue
		}
		if isInvalidTokenError(resp.StatusCode, respBytes) && f.onInvalidToken != nil {
			f.onInvalidToken(tok)
			continue
		}
		lastErr = fmt.Errorf("fcm HTTP %d: %s", resp.StatusCode, string(respBytes))
		f.log.Warn("fcm_send_rejected", "status", resp.StatusCode, "kind", data["kind"])
	}
	return lastErr
}

func (f *FCMSender) getAccessToken(ctx context.Context) (string, error) {
	f.mu.Lock()
	if f.cachedToken != "" && time.Now().Before(f.tokenExpiry) {
		tok := f.cachedToken
		f.mu.Unlock()
		return tok, nil
	}
	f.mu.Unlock()

	now := time.Now().Unix()
	headerB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claimsJSON, err := json.Marshal(map[string]any{
		"iss":   f.clientEmail,
		"scope": fcmScope,
		"aud":   f.tokenURI,
		"iat":   now,
		"exp":   now + 3600,
	})
	if err != nil {
		return "", err
	}
	signingInput := headerB64 + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.privateKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	assertion := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)

	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
	form.Set("assertion", assertion)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.tokenURI, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := f.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("oauth token HTTP %d: %s", resp.StatusCode, string(raw))
	}
	var tokResp struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &tokResp); err != nil || tokResp.AccessToken == "" {
		return "", fmt.Errorf("invalid oauth token response: %w", err)
	}
	if tokResp.ExpiresIn <= 0 {
		tokResp.ExpiresIn = 3600
	}
	f.mu.Lock()
	f.cachedToken = tokResp.AccessToken
	f.tokenExpiry = time.Now().Add(time.Duration(tokResp.ExpiresIn-120) * time.Second)
	f.mu.Unlock()
	return tokResp.AccessToken, nil
}

func isInvalidTokenError(status int, body []byte) bool {
	if status == http.StatusNotFound {
		return true
	}
	upper := strings.ToUpper(string(body))
	return strings.Contains(upper, "UNREGISTERED")
}
