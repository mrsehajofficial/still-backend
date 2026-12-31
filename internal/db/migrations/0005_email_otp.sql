-- Registration email OTP verification (HMAC-SHA256 hashed, 15m TTL, 5-attempt lockout)
-- and failed-attempt tracking on email_tokens.

CREATE TABLE IF NOT EXISTS pending_registrations (
    email           CITEXT PRIMARY KEY,
    username        CITEXT NOT NULL,
    display_name    TEXT NOT NULL,
    password_hash   TEXT NOT NULL,
    otp_hash        BYTEA NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    failed_attempts INT NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_pending_registrations_expires ON pending_registrations (expires_at);

ALTER TABLE email_tokens ADD COLUMN IF NOT EXISTS failed_attempts INT NOT NULL DEFAULT 0;
