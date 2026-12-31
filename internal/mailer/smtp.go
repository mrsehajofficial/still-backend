package mailer

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"net/smtp"
	"strings"
)

// Sender delivers transactional emails (verification & password reset).
type Sender interface {
	Enabled() bool
	Send(to, subject, body string) error
}

type SMTPSender struct {
	host string
	port string
	user string
	pass string
	from string
	log  *slog.Logger
}

func NewSMTPSender(host, port, user, pass, from string, log *slog.Logger) *SMTPSender {
	if port == "" {
		port = "587"
	}
	return &SMTPSender{
		host: strings.TrimSpace(host),
		port: strings.TrimSpace(port),
		user: user,
		pass: pass,
		from: strings.TrimSpace(from),
		log:  log,
	}
}

func (s *SMTPSender) Enabled() bool {
	return s.host != "" && s.from != ""
}

func (s *SMTPSender) Send(to, subject, body string) error {
	if !s.Enabled() {
		if s.log != nil {
			s.log.Warn("smtp_disabled_email_not_sent", "subject", subject)
		}
		return fmt.Errorf("smtp not configured")
	}
	cleanTo, err := ValidateSingleRecipient(to)
	if err != nil {
		return err
	}
	cleanSubject, err := ValidateSubject(subject)
	if err != nil {
		return err
	}
	addr := s.host + ":" + s.port
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s\r\n",
		s.from, cleanTo, cleanSubject, body)
	var auth smtp.Auth
	if s.user != "" {
		auth = smtp.PlainAuth("", s.user, s.pass, s.host)
	}
	if s.port == "465" {
		conn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: s.host, MinVersion: tls.VersionTLS12})
		if err != nil {
			return err
		}
		client, err := smtp.NewClient(conn, s.host)
		if err != nil {
			return err
		}
		defer func() { _ = client.Quit() }()
		if auth != nil {
			if err := client.Auth(auth); err != nil {
				return err
			}
		}
		if err := client.Mail(s.from); err != nil {
			return err
		}
		if err := client.Rcpt(cleanTo); err != nil {
			return err
		}
		w, err := client.Data()
		if err != nil {
			return err
		}
		if _, err := w.Write([]byte(msg)); err != nil {
			return err
		}
		return w.Close()
	}
	return smtp.SendMail(addr, auth, s.from, []string{cleanTo}, []byte(msg))
}
