-- Ledger coverage for derived rows: findings (risk_tags, per event),
-- decisions, approvals and integrity events. Each write chains a "seal"
-- record (source `seal`) whose raw blob is the canonical JSON of the row(s);
-- `helmlock verify` recomputes it from the table and compares. This table
-- only remembers the latest seal per row so writers can skip unchanged
-- rows; verification never trusts it.
CREATE TABLE row_seals (
    tbl  TEXT NOT NULL,
    key  TEXT NOT NULL,
    hash TEXT NOT NULL,
    seq  INTEGER NOT NULL,
    PRIMARY KEY (tbl, key)
) STRICT;

-- Rows written before this migration are sealed once on the next open, as
-- `seal.backfill` records: chained from then on, not from when written.
INSERT INTO meta (key, value) VALUES ('row_seals_backfill', 'pending')
    ON CONFLICT (key) DO UPDATE SET value = excluded.value;
