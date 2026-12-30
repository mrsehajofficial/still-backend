-- Phase 5: FK-safe account deletion, abuse reports, email verification / password reset tokens, and Still Plus entitlements.
-- Rollback note: drop subscriptions, email_tokens, abuse_reports; restoring NOT NULL FKs requires no orphaned NULL rows.

-- 1) Allow deleting user accounts cleanly without losing shared conversation history or call logs.
ALTER TABLE conversations ALTER COLUMN created_by DROP NOT NULL;
ALTER TABLE conversations DROP CONSTRAINT IF EXISTS conversations_created_by_fkey;
ALTER TABLE conversations ADD CONSTRAINT conversations_created_by_fkey
    FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE messages ALTER COLUMN sender_id DROP NOT NULL;
ALTER TABLE messages DROP CONSTRAINT IF EXISTS messages_sender_id_fkey;
ALTER TABLE messages ADD CONSTRAINT messages_sender_id_fkey
    FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE messages ALTER COLUMN sender_device DROP NOT NULL;
ALTER TABLE messages DROP CONSTRAINT IF EXISTS messages_sender_device_fkey;
ALTER TABLE messages ADD CONSTRAINT messages_sender_device_fkey
    FOREIGN KEY (sender_device) REFERENCES devices(id) ON DELETE SET NULL;

ALTER TABLE call_logs ALTER COLUMN caller_id DROP NOT NULL;
ALTER TABLE call_logs DROP CONSTRAINT IF EXISTS call_logs_caller_id_fkey;
ALTER TABLE call_logs ADD CONSTRAINT call_logs_caller_id_fkey
    FOREIGN KEY (caller_id) REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE call_logs ALTER COLUMN callee_id DROP NOT NULL;
ALTER TABLE call_logs DROP CONSTRAINT IF EXISTS call_logs_callee_id_fkey;
ALTER TABLE call_logs ADD CONSTRAINT call_logs_callee_id_fkey
    FOREIGN KEY (callee_id) REFERENCES users(id) ON DELETE SET NULL;

-- 2) Abuse reports (user-initiated voluntary context only — server never scans E2EE messages).
CREATE TABLE IF NOT EXISTS abuse_reports (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    reporter_id       UUID REFERENCES users(id) ON DELETE SET NULL,
    reported_user_id  UUID REFERENCES users(id) ON DELETE SET NULL,
    conversation_id   UUID REFERENCES conversations(id) ON DELETE SET NULL,
    message_id        UUID REFERENCES messages(id) ON DELETE SET NULL,
    category          TEXT NOT NULL CHECK (category IN ('spam', 'harassment', 'hate', 'impersonation', 'csam', 'malware', 'other')),
    note              TEXT NOT NULL DEFAULT '' CHECK (char_length(note) <= 1000),
    voluntary_context TEXT NOT NULL DEFAULT '' CHECK (char_length(voluntary_context) <= 2000),
    status            TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'reviewing', 'resolved', 'dismissed')),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_abuse_reports_status_created ON abuse_reports (status, created_at DESC);

-- 3) Email verification & password reset tokens (SHA-256 hashed, single-use).
CREATE TABLE IF NOT EXISTS email_tokens (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose     TEXT NOT NULL CHECK (purpose IN ('verify_email', 'reset_password')),
    token_hash  BYTEA UNIQUE NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_email_tokens_user_purpose ON email_tokens (user_id, purpose) WHERE used_at IS NULL;

-- 4) Still Plus subscription entitlements (server-verified source of truth).
CREATE TABLE IF NOT EXISTS subscriptions (
    user_id             UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    plan                TEXT NOT NULL DEFAULT 'free' CHECK (plan IN ('free', 'plus')),
    platform            TEXT NOT NULL DEFAULT 'play',
    product_id          TEXT NOT NULL DEFAULT '',
    purchase_token_hash BYTEA,
    status              TEXT NOT NULL DEFAULT 'inactive' CHECK (status IN ('inactive', 'active', 'grace', 'paused', 'expired', 'refunded')),
    current_period_end  TIMESTAMPTZ,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
