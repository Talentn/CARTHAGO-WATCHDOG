-- Indexes for startup recovery and retention pruning.
CREATE INDEX IF NOT EXISTS sessions_active ON sessions (created_ms) WHERE state = 'active';
CREATE INDEX IF NOT EXISTS sessions_created ON sessions (created_ms);
CREATE INDEX IF NOT EXISTS sessions_device ON sessions (device_id);
CREATE INDEX IF NOT EXISTS attestations_session ON attestations (session_id);
CREATE INDEX IF NOT EXISTS attestations_device ON attestations (device_id);
