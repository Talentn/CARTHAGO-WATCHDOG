-- Indexes for what the gateway does at a start and when it prunes (docs/operations.md).
-- No table or column changes.

-- A start reads the sessions that were live when the last process stopped.
CREATE INDEX IF NOT EXISTS sessions_active ON sessions (created_ms) WHERE state = 'active';

-- Pruning takes ended sessions oldest first, removes the attestations of each, and then
-- the device keys that no session and no attestation names any more.
CREATE INDEX IF NOT EXISTS sessions_created ON sessions (created_ms);
CREATE INDEX IF NOT EXISTS sessions_device ON sessions (device_id);
CREATE INDEX IF NOT EXISTS attestations_session ON attestations (session_id);
CREATE INDEX IF NOT EXISTS attestations_device ON attestations (device_id);
