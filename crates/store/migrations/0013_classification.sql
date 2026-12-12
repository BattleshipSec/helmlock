-- Detection v2 (D2): data classification on events, derived at import
-- (crates/core/src/classify.rs) and backfilled once for older events.
--   classes  JSON array: secret, credential, pii, source_code, config
--   origin   user | project_file | external_file | web | mcp | command | agent
ALTER TABLE events ADD COLUMN classes TEXT;
ALTER TABLE events ADD COLUMN origin TEXT;
CREATE INDEX events_origin ON events (origin, ts DESC);
