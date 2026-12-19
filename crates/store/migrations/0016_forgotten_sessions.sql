-- Sessions deleted on purpose (`helmlock forget`, local retention). The
-- signed `forget` ledger records are the evidence; this table lets the
-- importer skip sessions the user forgot (reason `user`), so a transcript
-- that is still on disk doesn't bring them back.
CREATE TABLE forgotten_sessions (
    id           TEXT PRIMARY KEY,
    forgotten_at INTEGER NOT NULL,
    reason       TEXT NOT NULL CHECK (reason IN ('user', 'retention'))
) STRICT;
