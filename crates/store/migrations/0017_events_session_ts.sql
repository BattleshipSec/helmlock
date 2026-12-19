-- The importer folds a session's context incrementally, reading the
-- session's events after the last folded (ts, seq): index that order, so
-- each read doesn't scan the whole session (DECISIONS #201).
CREATE INDEX events_session_ts ON events (session_id, ts, seq);
