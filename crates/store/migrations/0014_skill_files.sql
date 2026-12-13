-- Detection v2 (D5): agent extension files (skills, commands, subagents,
-- plugins, rules, MCP configurations) seen by `helmlock skills`, so a scan
-- can say what's new or changed since the last one. Local only: paths are
-- this machine's.
--   hash          SHA-256 of the file's content
--   findings      JSON array of helmlock_core::skills::Finding
--   max_severity  0 none … 5 critical
CREATE TABLE skill_files (
    path         TEXT PRIMARY KEY,
    agent        TEXT NOT NULL,
    what         TEXT NOT NULL,
    hash         TEXT NOT NULL,
    first_seen   INTEGER NOT NULL,
    last_seen    INTEGER NOT NULL,
    changed_at   INTEGER,
    findings     TEXT NOT NULL DEFAULT '[]',
    max_severity INTEGER NOT NULL DEFAULT 0
);
