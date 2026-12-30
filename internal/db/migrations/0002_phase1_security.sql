-- Phase 1: Post-quantum Kyber-1024 (ML-KEM-1024) prekey storage & device key metadata.
-- Rollback note: delete kind=3 rows, drop devices.last_key_upload_at, restore prekeys_kind_check CHECK (kind IN (1, 2)).

ALTER TABLE prekeys DROP CONSTRAINT IF EXISTS prekeys_kind_check;
ALTER TABLE prekeys ADD CONSTRAINT prekeys_kind_check CHECK (kind IN (1, 2, 3));

ALTER TABLE devices ADD COLUMN IF NOT EXISTS last_key_upload_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_prekeys_kyber
    ON prekeys (device_id, kind, id)
    WHERE consumed_at IS NULL AND kind = 3;
