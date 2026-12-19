//! Deleting sessions on purpose (`helmlock forget`, local retention) and
//! reporting the storage helmlock uses.
//!
//! Forgetting a session deletes its events (with their findings, secret
//! sightings, file touches and search entries), its decisions and approvals,
//! its quarantined records, and every blob only it referenced: raw source
//! records, full outputs and seal contents. The ledger itself is
//! append-only, so its records (hashes, ids, timestamps and the source file
//! name) stay; a signed `forget` record ([`Forgetting`]) is chained instead,
//! and `verify` treats the content those records and seals covered as
//! pruned. Content deleted without such a record still fails `verify`.
//!
//! Integrity events (pauses, removed hooks) are kept: they are about
//! helmlock itself, not the session's content.

use helmlock_core::ids::sha256_hex;
use helmlock_core::ledger::{FORGET_SOURCE, Forgetting, LedgerRecord};
use rusqlite::{Connection, params};

use crate::{DataDir, Error, Store, ledger};

/// Why sessions are forgotten.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The user asked (`helmlock forget`).
    User,
    /// The local retention setting.
    Retention,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::User => "user",
            Reason::Retention => "retention",
        }
    }
}

/// What a deletion removed.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ForgetReport {
    pub sessions: u64,
    pub events: u64,
    /// Ledger records whose content was deleted (the records stay).
    pub records: u64,
    pub blobs: u64,
    /// Uncompressed size of the deleted blobs.
    pub blob_bytes: u64,
}

/// Was `id` forgotten by the user? The importer skips such sessions.
pub(crate) fn is_forgotten(conn: &Connection, id: &str) -> Result<bool, Error> {
    Ok(conn
        .prepare_cached("SELECT 1 FROM forgotten_sessions WHERE id = ?1 AND reason = 'user'")?
        .exists([id])?)
}

impl Store {
    /// Ids of the stored sessions recorded in project directory `path`.
    pub fn sessions_in_project(&self, path: &str) -> Result<Vec<String>, Error> {
        let trimmed = path.trim_end_matches(['/', '\\']);
        let mut stmt = self
            .conn()
            .prepare("SELECT id FROM sessions WHERE project_path IN (?1, ?2) ORDER BY id")?;
        let ids = stmt
            .query_map(params![trimmed, format!("{trimmed}/")], |r| r.get(0))?
            .collect::<Result<Vec<String>, _>>()?;
        Ok(ids)
    }

    /// Ids of sessions whose last activity is before `cutoff_ms`.
    pub fn sessions_before(&self, cutoff_ms: i64) -> Result<Vec<String>, Error> {
        let mut stmt = self.conn().prepare(
            "SELECT id FROM sessions WHERE COALESCE(ended_at, started_at, updated_at) < ?1 ORDER BY id",
        )?;
        let ids = stmt
            .query_map([cutoff_ms], |r| r.get(0))?
            .collect::<Result<Vec<String>, _>>()?;
        Ok(ids)
    }

    /// Delete `ids` (unknown ids are ignored) and chain a signed record of
    /// the deletion, followed by a checkpoint. One transaction.
    pub fn forget_sessions(
        &mut self,
        ids: &[String],
        reason: Reason,
        now: i64,
    ) -> Result<ForgetReport, Error> {
        let Some(identity) = self.identity() else {
            return Err(Error::Ledger("this store is read-only".into()));
        };
        let conn = self.conn();
        // Overwrite deleted content in the database file too.
        conn.pragma_update(None, "secure_delete", "ON")?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let result = forget_in_tx(conn, identity, ids, reason, now);
        match result {
            Ok(r) => {
                conn.execute_batch("COMMIT")?;
                let _ = conn.execute_batch(
                    "DROP TABLE IF EXISTS temp.forget_ids;
                     DROP TABLE IF EXISTS temp.forget_seqs;
                     DROP TABLE IF EXISTS temp.forget_blobs;",
                );
                // Best effort: fold the WAL (which still holds old pages)
                // back into the database file.
                if r.sessions > 0 {
                    let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
                }
                Ok(r)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }
}

fn count(conn: &Connection, sql: &str) -> Result<u64, Error> {
    let n: i64 = conn.query_row(sql, [], |r| r.get(0))?;
    Ok(u64::try_from(n).unwrap_or(0))
}

fn forget_in_tx(
    conn: &Connection,
    identity: &ledger::Identity,
    ids: &[String],
    reason: Reason,
    now: i64,
) -> Result<ForgetReport, Error> {
    conn.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS forget_ids (id TEXT PRIMARY KEY);
         CREATE TEMP TABLE IF NOT EXISTS forget_seqs (seq INTEGER PRIMARY KEY);
         CREATE TEMP TABLE IF NOT EXISTS forget_blobs (hash TEXT PRIMARY KEY);
         DELETE FROM temp.forget_ids; DELETE FROM temp.forget_seqs; DELETE FROM temp.forget_blobs;",
    )?;
    {
        let mut ins = conn.prepare(
            "INSERT OR IGNORE INTO temp.forget_ids (id) SELECT id FROM sessions WHERE id = ?1",
        )?;
        for id in ids {
            ins.execute([id])?;
        }
    }
    let mut report = ForgetReport {
        sessions: count(conn, "SELECT count(*) FROM temp.forget_ids")?,
        ..Default::default()
    };
    if report.sessions == 0 {
        return Ok(report);
    }
    report.events = count(
        conn,
        "SELECT count(*) FROM events WHERE session_id IN (SELECT id FROM temp.forget_ids)",
    )?;
    // The ledger records of those sessions, and every blob they or the
    // sessions' rows reference: the candidates for deletion.
    conn.execute_batch(
        "INSERT INTO temp.forget_seqs (seq)
           SELECT seq FROM ledger
           WHERE json_extract(record, '$.session') IN (SELECT id FROM temp.forget_ids);
         INSERT OR IGNORE INTO temp.forget_blobs (hash)
           SELECT l.raw_blob FROM ledger l JOIN temp.forget_seqs f ON f.seq = l.seq
           WHERE l.raw_blob IS NOT NULL;
         INSERT OR IGNORE INTO temp.forget_blobs (hash)
           SELECT j.value FROM ledger l JOIN temp.forget_seqs f ON f.seq = l.seq,
             json_each(l.record, '$.blobs') j;
         INSERT OR IGNORE INTO temp.forget_blobs (hash)
           SELECT h FROM (
             SELECT input_blob AS h FROM events WHERE session_id IN (SELECT id FROM temp.forget_ids)
             UNION SELECT output_blob FROM events WHERE session_id IN (SELECT id FROM temp.forget_ids)
             UNION SELECT raw_blob FROM events WHERE session_id IN (SELECT id FROM temp.forget_ids)
             UNION SELECT raw_blob FROM quarantine WHERE session_id IN (SELECT id FROM temp.forget_ids)
           ) WHERE h IS NOT NULL;",
    )?;
    report.records = count(conn, "SELECT count(*) FROM temp.forget_seqs")?;
    // Keep blobs anything else still references (content-addressed blobs
    // can be shared, e.g. identical outputs in two sessions).
    conn.execute_batch(
        "DELETE FROM temp.forget_blobs WHERE hash IN (
           SELECT input_blob FROM events
             WHERE session_id NOT IN (SELECT id FROM temp.forget_ids)
               AND input_blob IN (SELECT hash FROM temp.forget_blobs)
           UNION SELECT output_blob FROM events
             WHERE session_id NOT IN (SELECT id FROM temp.forget_ids)
               AND output_blob IN (SELECT hash FROM temp.forget_blobs)
           UNION SELECT raw_blob FROM events
             WHERE session_id NOT IN (SELECT id FROM temp.forget_ids)
               AND raw_blob IN (SELECT hash FROM temp.forget_blobs)
           UNION SELECT raw_blob FROM quarantine
             WHERE (session_id IS NULL OR session_id NOT IN (SELECT id FROM temp.forget_ids))
               AND raw_blob IN (SELECT hash FROM temp.forget_blobs)
           UNION SELECT receipt_hash FROM integrity_events
             WHERE receipt_hash IN (SELECT hash FROM temp.forget_blobs)
           UNION SELECT receipt_hash FROM decisions
             WHERE session_id NOT IN (SELECT id FROM temp.forget_ids)
               AND receipt_hash IN (SELECT hash FROM temp.forget_blobs)
           UNION SELECT receipt_hash FROM approvals
             WHERE session_id NOT IN (SELECT id FROM temp.forget_ids)
               AND receipt_hash IN (SELECT hash FROM temp.forget_blobs));
         DELETE FROM temp.forget_blobs WHERE EXISTS (
           SELECT 1 FROM ledger l WHERE l.raw_blob = temp.forget_blobs.hash
             AND l.seq NOT IN (SELECT seq FROM temp.forget_seqs));
         DELETE FROM temp.forget_blobs WHERE hash IN (
           SELECT j.value FROM ledger l, json_each(l.record, '$.blobs') j
           WHERE l.record NOT LIKE '%\"blobs\":[]%'
             AND l.seq NOT IN (SELECT seq FROM temp.forget_seqs));",
    )?;
    let (blobs, bytes): (i64, i64) = conn.query_row(
        "SELECT count(*), COALESCE(SUM(size), 0) FROM blobs
         WHERE hash IN (SELECT hash FROM temp.forget_blobs)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    report.blobs = u64::try_from(blobs).unwrap_or(0);
    report.blob_bytes = u64::try_from(bytes).unwrap_or(0);

    conn.execute_batch(
        "DELETE FROM row_seals WHERE
           (tbl = 'findings' AND key IN
              (SELECT id FROM events WHERE session_id IN (SELECT id FROM temp.forget_ids)))
           OR (tbl = 'decisions' AND key IN
              (SELECT id FROM decisions WHERE session_id IN (SELECT id FROM temp.forget_ids)))
           OR (tbl = 'approvals' AND key IN
              (SELECT id FROM approvals WHERE session_id IN (SELECT id FROM temp.forget_ids)));
         DELETE FROM events_fts WHERE rowid IN (
           SELECT fts_rowid FROM events
           WHERE session_id IN (SELECT id FROM temp.forget_ids) AND fts_rowid IS NOT NULL);
         DELETE FROM events_fts WHERE session_id IN (SELECT id FROM temp.forget_ids);
         UPDATE seen_entities SET first_event_id = NULL WHERE first_event_id IN
           (SELECT id FROM events WHERE session_id IN (SELECT id FROM temp.forget_ids));
         UPDATE mcp_servers SET first_event_id = NULL WHERE first_event_id IN
           (SELECT id FROM events WHERE session_id IN (SELECT id FROM temp.forget_ids));
         UPDATE tools SET first_event_id = NULL WHERE first_event_id IN
           (SELECT id FROM events WHERE session_id IN (SELECT id FROM temp.forget_ids));
         UPDATE inventory_changes SET event_id = NULL WHERE event_id IN
           (SELECT id FROM events WHERE session_id IN (SELECT id FROM temp.forget_ids));
         DELETE FROM decisions WHERE session_id IN (SELECT id FROM temp.forget_ids);
         DELETE FROM approvals WHERE session_id IN (SELECT id FROM temp.forget_ids);
         DELETE FROM quarantine WHERE session_id IN (SELECT id FROM temp.forget_ids);
         DELETE FROM hooked_calls WHERE session_id IN (SELECT id FROM temp.forget_ids);
         DELETE FROM secret_sightings WHERE session_id IN (SELECT id FROM temp.forget_ids);
         DELETE FROM file_touches WHERE session_id IN (SELECT id FROM temp.forget_ids);
         DELETE FROM events WHERE session_id IN (SELECT id FROM temp.forget_ids);
         DELETE FROM sessions WHERE id IN (SELECT id FROM temp.forget_ids);
         DELETE FROM blobs WHERE hash IN (SELECT hash FROM temp.forget_blobs);",
    )?;
    let forgotten: Vec<String> = {
        let mut stmt = conn.prepare("SELECT id FROM temp.forget_ids ORDER BY id")?;
        stmt.query_map([], |r| r.get(0))?
            .collect::<Result<Vec<String>, _>>()?
    };
    {
        let mut ins = conn.prepare(
            "INSERT INTO forgotten_sessions (id, forgotten_at, reason) VALUES (?1, ?2, ?3)
             ON CONFLICT (id) DO UPDATE SET forgotten_at = excluded.forgotten_at,
               reason = CASE WHEN forgotten_sessions.reason = 'user' THEN 'user' ELSE excluded.reason END",
        )?;
        for id in &forgotten {
            ins.execute(params![id, now, reason.as_str()])?;
        }
    }
    // The signed statement of what was deleted, chained, then a checkpoint
    // so it is covered by a signature right away.
    let statement = Forgetting::sign(
        &identity.key,
        &identity.chain_id,
        reason.as_str(),
        forgotten,
        (report.records, report.blobs),
        now,
    )
    .map_err(|e| Error::Ledger(e.to_string()))?;
    let text = statement
        .canonical()
        .map_err(|e| Error::Ledger(e.to_string()))?;
    let hash = sha256_hex(text.as_bytes());
    crate::ingest::put_blob(conn, &hash, text.as_bytes())?;
    let head = ledger::head(conn)?;
    ledger::append(
        conn,
        &head,
        LedgerRecord {
            v: 0,
            seq: 0,
            ts: now,
            source: FORGET_SOURCE.to_owned(),
            origin: format!("forget/{}", reason.as_str()),
            line: None,
            // Never a session: a later deletion must not take this
            // record's content with it.
            session: None,
            raw: hash,
            blobs: Vec::new(),
            events: Vec::new(),
        },
    )?;
    ledger::maybe_checkpoint(conn, identity, now, true)?;
    Ok(report)
}

/// Disk space helmlock uses in its data directory.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct StorageReport {
    /// The database file, its write-ahead log and shared-memory file.
    pub database_bytes: u64,
    /// Of the database, pages freed by deletions and reused for new data.
    pub free_bytes: u64,
    /// The hook spool (records waiting to be imported, and their archive).
    pub spool_bytes: u64,
    /// Uncompressed size of the stored blobs (raw records, full outputs).
    pub blob_bytes: u64,
    pub blobs: u64,
    pub sessions: u64,
    pub events: u64,
    /// Start of the oldest stored session (ms since the epoch).
    pub oldest_session: Option<i64>,
    pub forgotten_sessions: u64,
}

fn path_size(p: &std::path::Path) -> u64 {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => std::fs::read_dir(p)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| path_size(&e.path()))
            .sum(),
        Ok(m) => m.len(),
        Err(_) => 0,
    }
}

impl StorageReport {
    pub fn total_bytes(&self) -> u64 {
        self.database_bytes + self.spool_bytes
    }
}

/// Storage of the database `conn` (read-only is fine) in data directory
/// `dir`.
pub fn storage(conn: &Connection, dir: &DataDir) -> Result<StorageReport, Error> {
    let db = dir.db_path();
    let mut database_bytes = 0;
    for suffix in ["", "-wal", "-shm"] {
        let mut p = db.clone().into_os_string();
        p.push(suffix);
        database_bytes += path_size(std::path::Path::new(&p));
    }
    let page_size: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    let free_pages: i64 = conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
    let (blobs, blob_bytes): (i64, i64) = conn.query_row(
        "SELECT count(*), COALESCE(SUM(size), 0) FROM blobs",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let (sessions, oldest): (i64, Option<i64>) = conn.query_row(
        "SELECT count(*), MIN(COALESCE(started_at, updated_at)) FROM sessions",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let u = |n: i64| u64::try_from(n).unwrap_or(0);
    Ok(StorageReport {
        database_bytes,
        free_bytes: u(page_size.saturating_mul(free_pages)),
        spool_bytes: path_size(&dir.spool_dir()),
        blob_bytes: u(blob_bytes),
        blobs: u(blobs),
        sessions: u(sessions),
        events: count(conn, "SELECT count(*) FROM events")?,
        oldest_session: oldest,
        forgotten_sessions: count(conn, "SELECT count(*) FROM forgotten_sessions")?,
    })
}
