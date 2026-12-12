-- Detection v2 (D2): data classification on events, synced from laptops.
-- Applied to every org schema, new or existing; idempotent.
ALTER TABLE events ADD COLUMN IF NOT EXISTS classes TEXT;
ALTER TABLE events ADD COLUMN IF NOT EXISTS origin TEXT;
CREATE INDEX IF NOT EXISTS events_origin ON events (origin, ts DESC);
