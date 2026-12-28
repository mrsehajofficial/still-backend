CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS citext;

CREATE TABLE IF NOT EXISTS users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email           CITEXT UNIQUE NOT NULL,
    email_verified  BOOLEAN NOT NULL DEFAULT FALSE,
    username        CITEXT UNIQUE NOT NULL CHECK (username ~ '^[a-z0-9._]{3,30}$'),
    display_name    TEXT NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 64),
    bio             TEXT NOT NULL DEFAULT '' CHECK (char_length(bio) <= 240),
    avatar_key      TEXT,
    status_text     TEXT NOT NULL DEFAULT '' CHECK (char_length(status_text) <= 80),
    password_hash   TEXT NOT NULL,
    totp_enabled    BOOLEAN NOT NULL DEFAULT FALSE,
    totp_secret_enc BYTEA,
    is_private      BOOLEAN NOT NULL DEFAULT TRUE,
    show_read_rcpts BOOLEAN NOT NULL DEFAULT TRUE,
    show_typing     BOOLEAN NOT NULL DEFAULT TRUE,
    show_last_seen  BOOLEAN NOT NULL DEFAULT TRUE,
    reels_free_since TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_users_username_prefix ON users (lower(username) text_pattern_ops);

CREATE TABLE IF NOT EXISTS devices (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_name     TEXT NOT NULL CHECK (char_length(device_name) BETWEEN 1 AND 100),
    platform        TEXT NOT NULL CHECK (platform IN ('android', 'desktop_android', 'web')),
    identity_key    BYTEA,
    registration_id INTEGER NOT NULL DEFAULT 0,
    fcm_token       TEXT,
    last_active_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_devices_user_active ON devices (user_id) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS sessions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id       UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    family_id       UUID NOT NULL,
    refresh_hash    BYTEA UNIQUE NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    used_at         TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    user_agent      TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_sessions_family ON sessions (family_id);
CREATE INDEX IF NOT EXISTS idx_sessions_user_active ON sessions (user_id) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS prekeys (
    id              BIGSERIAL PRIMARY KEY,
    device_id       UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    key_id          INTEGER NOT NULL,
    kind            SMALLINT NOT NULL CHECK (kind IN (1, 2)), -- 1=signed_prekey, 2=one_time_prekey
    public_key      BYTEA NOT NULL,
    signature       BYTEA,
    consumed_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (device_id, kind, key_id)
);

CREATE INDEX IF NOT EXISTS idx_prekeys_available ON prekeys (device_id, kind, id) WHERE consumed_at IS NULL;

CREATE TABLE IF NOT EXISTS totp_recovery_codes (
    id              BIGSERIAL PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash       TEXT NOT NULL,
    used_at         TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_totp_recovery_user ON totp_recovery_codes (user_id) WHERE used_at IS NULL;

CREATE TABLE IF NOT EXISTS friendships (
    requester_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    addressee_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    status          SMALLINT NOT NULL CHECK (status IN (1, 2, 3)), -- 1=pending, 2=accepted, 3=blocked
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (requester_id, addressee_id),
    CHECK (requester_id <> addressee_id)
);

CREATE INDEX IF NOT EXISTS idx_friendships_addressee ON friendships (addressee_id, status);

CREATE TABLE IF NOT EXISTS conversations (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    kind            SMALLINT NOT NULL CHECK (kind IN (1, 2)), -- 1=dm, 2=group
    dm_pair_key     TEXT UNIQUE, -- canonical "minUUID:maxUUID" for 1:1 deduplication
    title           TEXT,
    avatar_key      TEXT,
    theme_id        TEXT NOT NULL DEFAULT 'classic',
    next_seq        BIGINT NOT NULL DEFAULT 0,
    created_by      UUID NOT NULL REFERENCES users(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS conversation_members (
    conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role            SMALLINT NOT NULL DEFAULT 0 CHECK (role IN (0, 1)), -- 0=member, 1=admin
    nickname        TEXT,
    muted_until     TIMESTAMPTZ,
    last_read_seq   BIGINT NOT NULL DEFAULT 0,
    last_deliv_seq  BIGINT NOT NULL DEFAULT 0,
    joined_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (conversation_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_conv_members_user ON conversation_members (user_id, conversation_id);

CREATE TABLE IF NOT EXISTS messages (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    seq             BIGINT NOT NULL,
    client_msg_id   UUID NOT NULL,
    sender_id       UUID NOT NULL REFERENCES users(id),
    sender_device   UUID NOT NULL REFERENCES devices(id),
    reply_to_msg_id UUID,
    msg_kind        SMALLINT NOT NULL CHECK (msg_kind BETWEEN 1 AND 6),
    edited_at       TIMESTAMPTZ,
    unsent_at       TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (conversation_id, seq),
    UNIQUE (sender_device, client_msg_id)
);

CREATE INDEX IF NOT EXISTS idx_messages_conv_seq ON messages (conversation_id, seq DESC);

CREATE TABLE IF NOT EXISTS message_envelopes (
    message_id          UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    recipient_device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    protocol_version    SMALLINT NOT NULL,
    ciphertext          BYTEA NOT NULL,
    PRIMARY KEY (message_id, recipient_device_id)
);

CREATE TABLE IF NOT EXISTS message_reactions (
    message_id      UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    emoji_cipher    BYTEA NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (message_id, user_id)
);

CREATE TABLE IF NOT EXISTS attachments (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    object_key      TEXT UNIQUE NOT NULL,
    size_bytes      BIGINT NOT NULL CHECK (size_bytes > 0),
    sha256_cipher   BYTEA,
    uploaded_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_attachments_conv ON attachments (conversation_id, created_at DESC) WHERE uploaded_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS call_logs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    caller_id       UUID NOT NULL REFERENCES users(id),
    callee_id       UUID NOT NULL REFERENCES users(id),
    media_kind      SMALLINT NOT NULL CHECK (media_kind IN (1, 2)),
    outcome         SMALLINT NOT NULL CHECK (outcome BETWEEN 1 AND 5),
    started_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    answered_at     TIMESTAMPTZ,
    ended_at        TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_call_logs_conv ON call_logs (conversation_id, started_at DESC);
