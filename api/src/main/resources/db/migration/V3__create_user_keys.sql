-- FR-5.2. One random AES-256 data key per user, stored only wrapped (AES-256-GCM) by the master key from
-- PV_MASTER_KEY. Deleting a user's row here is crypto-shredding (FR-5.5): every value encrypted with that key,
-- including copies in backups, becomes permanently unreadable.
CREATE TABLE user_keys (
    user_id          UUID PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    wrapped_data_key TEXT        NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL
);
