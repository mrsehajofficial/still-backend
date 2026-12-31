-- Web Connect QR login challenges and strict hard session expiry (3-hour browser sessions).
-- Rollback note: drop qr_login_challenges and drop column hard_expires_at from sessions.

ALTER TABLE sessions ADD COLUMN IF NOT EXISTS hard_expires_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS qr_login_challenges (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    poll_token_hash      BYTEA NOT NULL,
    qr_secret_hash       BYTEA NOT NULL,
    pairing_code         TEXT NOT NULL,
    browser_label        TEXT NOT NULL DEFAULT 'Web Browser' CHECK (char_length(browser_label) BETWEEN 1 AND 80),
    user_agent           TEXT NOT NULL DEFAULT '' CHECK (char_length(user_agent) <= 256),
    status               SMALLINT NOT NULL DEFAULT 0 CHECK (status IN (0, 1, 2, 3)), -- 0=pending, 1=approved, 2=claimed, 3=expired
    approved_user_id     UUID REFERENCES users(id) ON DELETE CASCADE,
    approved_device_id   UUID REFERENCES devices(id) ON DELETE CASCADE,
    approved_session_id  UUID REFERENCES sessions(id) ON DELETE CASCADE,
    approved_payload_enc BYTEA,
    expires_at           TIMESTAMPTZ NOT NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_qr_challenges_pairing ON qr_login_challenges (pairing_code) WHERE status = 0;
CREATE INDEX IF NOT EXISTS idx_qr_challenges_expires ON qr_login_challenges (expires_at);
