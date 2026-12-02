-- Algorithm of api_keys.key_hash. Keys created before the switch to BLAKE3 hold
-- SHA-256 and are upgraded on their first valid verify (see specs/01-architecture.md).
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS hash_alg VARCHAR(10) NOT NULL DEFAULT 'sha256';
