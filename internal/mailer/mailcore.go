package mailer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const DefaultMailCoreURL = "https://mail.still.publicvm.com/api/v1/send"

var basicEmailRe = regexp.MustCompile(`^[^@\s<>"]+@[^@\s<>"]+\.[^@\s<>"]+$`)

// RichSender is optionally implemented by senders that support both text and HTML bodies.
type RichSender interface {
	Sender
	SendRich(to, subject, text, html string) error
}

// MailRateLimitError reports a 429 from MailCore with its Retry-After duration.
type MailRateLimitError struct {
	RetryAfter time.Duration
}

func (e *MailRateLimitError) Error() string {
	return fmt.Sprintf("mail rate-limited; retry after %ds", int(e.RetryAfter.Seconds()))
}

// MailCoreSender delivers transactional email exclusively from the backend via MailCore HTTP API.
// Never ship MAILCORE_API_KEY in mobile or browser clients.
type MailCoreSender struct {
	apiURL     string
	apiKey     string
	from       string
	httpClient *http.Client
	log        *slog.Logger
}

func NewMailCoreSender(apiURL, apiKey, from string, log *slog.Logger) *MailCoreSender {
	u := strings.TrimSpace(apiURL)
	if u == "" {
		u = DefaultMailCoreURL
	}
	f := strings.TrimSpace(from)
	if f == "" {
		f = "verify@still.publicvm.com"
	}
	return &MailCoreSender{
		apiURL:     u,
		apiKey:     strings.TrimSpace(apiKey),
		from:       strings.ToLower(f),
		httpClient: &http.Client{Timeout: 10 * time.Second},
		log:        log,
	}
}

func (s *MailCoreSender) Enabled() bool {
	return s.apiURL != "" && s.apiKey != "" && s.from != ""
}

func (s *MailCoreSender) Send(to, subject, body string) error {
	return s.SendRich(to, subject, body, "")
}

func (s *MailCoreSender) SendRich(to, subject, text, html string) error {
	if !s.Enabled() {
		if s.log != nil {
			s.log.Warn("mailcore_disabled_email_not_sent", "subject", subject)
		}
		return errors.New("mailcore not configured")
	}
	cleanTo, err := ValidateSingleRecipient(to)
	if err != nil {
		return err
	}
	cleanSubject, err := ValidateSubject(subject)
	if err != nil {
		return err
	}
	payload := struct {
		From    string   `json:"from"`
		To      []string `json:"to"`
		Subject string   `json:"subject"`
		Text    string   `json:"text"`
		HTML    string   `json:"html,omitempty"`
	}{
		From:    s.from,
		To:      []string{cleanTo},
		Subject: cleanSubject,
		Text:    text,
		HTML:    html,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, s.apiURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

	if resp.StatusCode == http.StatusTooManyRequests {
		retrySec := 60
		if ra := strings.TrimSpace(resp.Header.Get("Retry-After")); ra != "" {
			if parsed, pErr := strconv.Atoi(ra); pErr == nil && parsed > 0 {
				retrySec = parsed
			}
		}
		return &MailRateLimitError{RetryAfter: time.Duration(retrySec) * time.Second}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errBody struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(respBody, &errBody)
		msg := errBody.Error
		if msg == "" {
			msg = fmt.Sprintf("status %d", resp.StatusCode)
		}
		if s.log != nil {
			s.log.Warn("mailcore_send_failed", "status", resp.StatusCode, "error", msg)
		}
		return fmt.Errorf("mailcore error (%d): %s", resp.StatusCode, msg)
	}
	return nil
}

// ValidateSingleRecipient trims, lowercases, checks max 254 chars, blocks CRLF injection,
// and ensures exactly one valid address.
func ValidateSingleRecipient(to string) (string, error) {
	if strings.ContainsAny(to, "\r\n,;") {
		return "", errors.New("invalid recipient address")
	}
	clean := strings.ToLower(strings.TrimSpace(to))
	if clean == "" || len(clean) > 254 || !basicEmailRe.MatchString(clean) {
		return "", errors.New("invalid recipient address")
	}
	return clean, nil
}

// ValidateSubject rejects header injection characters and empty subjects.
func ValidateSubject(subject string) (string, error) {
	if strings.ContainsAny(subject, "\r\n") {
		return "", errors.New("invalid email subject")
	}
	clean := strings.TrimSpace(subject)
	if clean == "" || len(clean) > 200 {
		return "", errors.New("invalid email subject")
	}
	return clean, nil
}
