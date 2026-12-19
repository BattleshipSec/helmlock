//! Ledger coverage for derived rows (findings, decisions, approvals and
//! integrity events).
//!
//! The ledger chains *observations*. The rows helmlock derives from them
//! (a rule's finding, a decision or approval read from a receipt) live in
//! ordinary tables an editor could change. So each time such a row is
//! written, a **seal** record is chained: `source` is `seal` (or
//! `seal.backfill` for rows that existed before sealing did), `origin` is
//! `<table>/<key>`, and `raw` is the SHA-256 of the canonical JSON of the
//! row(s), stored as a blob like any raw record. `verify` recomputes each
//! table's rows and compares them with the latest seal in the chain.
//!
//! Only the importer writes these rows; the hook only appends to its spool,
//! so none of this is on the hook's hot path.

use std::collections::BTreeMap;

use helmlock_core::ids::sha256_hex;
use helmlock_core::jcs;
use helmlock_core::ledger::LedgerRecord;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value as Json, json};

use crate::Error;
use crate::db::{Db, Value};

/// `source` of a seal record.
pub const SOURCE: &str = "seal";
/// `source` of a seal made by the one-time backfill (rows that existed
/// before sealing was introduced: chained from then on, not from when they
/// were written).
pub const SOURCE_BACKFILL: &str = "seal.backfill";

const META_BACKFILL: &str = "row_seals_backfill";

/// A sealed table. The column lists are fixed: a later migration adding a
/// column doesn't change what earlier seals cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// All of one event's `risk_tags` rows, keyed by event id.
    Findings,
    Decisions,
    Approvals,
    Integrity,
}

impl Kind {
    pub const ALL: [Kind; 4] = [
        Kind::Findings,
        Kind::Decisions,
        Kind::Approvals,
        Kind::Integrity,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Kind::Findings => "findings",
            Kind::Decisions => "decisions",
            Kind::Approvals => "approvals",
            Kind::Integrity => "integrity_events",
        }
    }

    fn table(self) -> &'static str {
        match self {
            Kind::Findings => "risk_tags",
            other => other.name(),
        }
    }

    fn key_col(self) -> &'static str {
        match self {
            Kind::Findings => "event_id",
            _ => "id",
        }
    }

    fn cols(self) -> &'static [&'static str] {
        match self {
            Kind::Findings => &[
                "rule_id",
                "severity",
                "title",
                "explanation",
                "owasp_id",
                "heuristic",
                "controls",
                "confidence",
            ],
            Kind::Decisions => &[
                "id",
                "event_id",
                "tool_use_id",
                "session_id",
                "agent",
                "ts",
                "phase",
                "decision",
                "enforced",
                "kind",
                "tool_name",
                "summary",
                "rules",
                "message",
                "guidance",
                "policy_fingerprint",
                "policy_source",
                "paused",
                "fail_mode",
                "fail_reason",
                "latency_us",
                "signed",
                "receipt_hash",
            ],
            Kind::Approvals => &[
                "id",
                "approval_id",
                "ts",
                "step",
                "agent",
                "session_id",
                "decision_id",
                "summary",
                "why",
                "verdict",
                "scope",
                "channel",
                "answerer",
                "answer_ms",
                "suspicious",
                "signed",
                "receipt_hash",
            ],
            Kind::Integrity => &[
                "id",
                "ts",
                "kind",
                "agent",
                "session_id",
                "detail",
                "receipt_hash",
            ],
        }
    }

    fn origin(self, key: &str) -> String {
        format!("{}/{key}", self.name())
    }

    fn parse_origin(origin: &str) -> Option<(Kind, &str)> {
        let (name, key) = origin.split_once('/')?;
        Kind::ALL
            .into_iter()
            .find(|k| k.name() == name)
            .map(|k| (k, key))
    }
}

fn to_json(v: &Value) -> Json {
    match v {
        Value::Null => Json::Null,
        Value::Int(i) => json!(i),
        Value::Real(f) => json!(f),
        Value::Text(s) => json!(s),
        Value::Blob(b) => json!(hex::encode(b)),
    }
}

/// What a seal covers.
pub struct Sealed {
    /// Canonical JSON `{"table", "key", "rows": [...]}` (findings ordered
    /// by rule id).
    pub text: String,
    pub session: Option<String>,
    pub rows: usize,
}

/// The current rows of `kind`/`key`, as a seal would cover them.
pub fn canonical(db: &dyn Db, kind: Kind, key: &str) -> Result<Sealed, Error> {
    let cols = kind.cols();
    let order = match kind {
        Kind::Findings => "rule_id",
        _ => "rowid",
    };
    let sql = format!(
        "SELECT {} FROM {} WHERE {} = ?1 ORDER BY {order}",
        cols.join(", "),
        kind.table(),
        kind.key_col()
    );
    let rows: Vec<Json> = db
        .query(&sql, &[key.into()])?
        .iter()
        .map(|r| {
            Json::Object(
                cols.iter()
                    .zip(&r.0)
                    .map(|(c, v)| ((*c).to_owned(), to_json(v)))
                    .collect(),
            )
        })
        .collect();
    let n = rows.len();
    let doc = json!({ "table": kind.name(), "key": key, "rows": rows });
    let text = jcs::canonicalize(&doc).map_err(|e| Error::Ledger(e.to_string()))?;
    let session = match kind {
        Kind::Findings => {
            db.query_one("SELECT session_id FROM events WHERE id = ?1", &[key.into()])?
        }
        _ => db.query_one(
            &format!("SELECT session_id FROM {} WHERE id = ?1", kind.table()),
            &[key.into()],
        )?,
    }
    .map(|r| r.opt_text(0))
    .transpose()?
    .flatten();
    Ok(Sealed {
        text,
        session,
        rows: n,
    })
}

/// Chain a seal of `kind`/`key` unless its latest seal already covers the
/// current rows. Returns whether one was appended.
pub(crate) fn seal(
    conn: &Connection,
    kind: Kind,
    key: &str,
    backfill: bool,
) -> Result<bool, Error> {
    let Sealed {
        text,
        session,
        rows,
    } = canonical(conn, kind, key)?;
    let hash = sha256_hex(text.as_bytes());
    let latest: Option<String> = conn
        .prepare_cached("SELECT hash FROM row_seals WHERE tbl = ?1 AND key = ?2")?
        .query_row(params![kind.name(), key], |r| r.get(0))
        .optional()?;
    if latest.as_deref() == Some(hash.as_str()) {
        return Ok(false);
    }
    // Rows that never existed and still don't: nothing to seal.
    if latest.is_none() && rows == 0 {
        return Ok(false);
    }
    crate::ingest::put_blob(conn, &hash, text.as_bytes())?;
    let head = crate::ledger::head(conn)?;
    let record = LedgerRecord {
        v: 0,
        seq: 0,
        ts: crate::now_ms(),
        source: if backfill { SOURCE_BACKFILL } else { SOURCE }.to_owned(),
        origin: kind.origin(key),
        line: None,
        session,
        raw: hash.clone(),
        blobs: Vec::new(),
        events: match kind {
            Kind::Findings => vec![key.to_owned()],
            _ => Vec::new(),
        },
    };
    let (seq, _) = crate::ledger::append(conn, &head, record)?;
    conn.prepare_cached(
        "INSERT INTO row_seals (tbl, key, hash, seq) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (tbl, key) DO UPDATE SET hash = excluded.hash, seq = excluded.seq",
    )?
    .execute(params![
        kind.name(),
        key,
        hash,
        i64::try_from(seq).unwrap_or(i64::MAX)
    ])?;
    Ok(true)
}

fn keys(db: &dyn Db, kind: Kind) -> Result<Vec<String>, Error> {
    db.query(
        &format!(
            "SELECT DISTINCT {} FROM {} ORDER BY 1",
            kind.key_col(),
            kind.table()
        ),
        &[],
    )?
    .iter()
    .map(|r| r.text(0))
    .collect()
}

/// Seal every event's findings again (after re-tagging), including events
/// whose findings are now gone.
pub(crate) fn reseal_findings(conn: &Connection) -> Result<u64, Error> {
    let mut all: std::collections::BTreeSet<String> =
        keys(conn, Kind::Findings)?.into_iter().collect();
    for r in conn.query("SELECT key FROM row_seals WHERE tbl = 'findings'", &[])? {
        all.insert(r.text(0)?);
    }
    let mut n = 0;
    for key in all {
        n += u64::from(seal(conn, Kind::Findings, &key, false)?);
    }
    Ok(n)
}

/// Once, after the migration that introduced sealing: seal every existing
/// row as a `seal.backfill` record. Returns the number of seals.
pub(crate) fn backfill(conn: &Connection) -> Result<u64, Error> {
    if crate::risk::meta(conn, META_BACKFILL)?.as_deref() != Some("pending") {
        return Ok(0);
    }
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let r = (|| {
        let mut n = 0;
        for kind in Kind::ALL {
            for key in keys(conn, kind)? {
                n += u64::from(seal(conn, kind, &key, true)?);
            }
        }
        crate::risk::set_meta(conn, META_BACKFILL, "done")?;
        Ok(n)
    })();
    match r {
        Ok(n) => {
            conn.execute_batch("COMMIT")?;
            if n > 0 {
                tracing::info!(
                    rows = n,
                    "sealed existing findings, decisions and approvals"
                );
            }
            Ok(n)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

/// The latest seal per row, collected while walking the chain.
#[derive(Debug, Default)]
pub(crate) struct Seals {
    latest: BTreeMap<(&'static str, String), (String, u64, bool)>,
    /// The session of each row's latest seal, where it has one.
    sessions: BTreeMap<(&'static str, String), String>,
}

impl Seals {
    /// Note a ledger record if it is a seal.
    pub(crate) fn note(&mut self, record: &LedgerRecord) {
        let backfill = record.source == SOURCE_BACKFILL;
        if !(backfill || record.source == SOURCE) {
            return;
        }
        if let Some((kind, key)) = Kind::parse_origin(&record.origin) {
            match &record.session {
                Some(s) => self
                    .sessions
                    .insert((kind.name(), key.to_owned()), s.clone()),
                None => self.sessions.remove(&(kind.name(), key.to_owned())),
            };
            self.latest.insert(
                (kind.name(), key.to_owned()),
                (record.raw.clone(), record.seq, backfill),
            );
        }
    }
}

/// What checking the sealed tables found.
#[derive(Debug, Default)]
pub(crate) struct Checked {
    pub rows: u64,
    pub backfilled: u64,
    /// Rows deleted with a session a signed deletion record names.
    pub pruned: u64,
    pub problem: Option<crate::ledger::Problem>,
}

/// Compare every sealed table with the latest seals in the chain. A row
/// that is gone is pruned, not tampering, when its latest seal names a
/// session that a later signed deletion record (`forgotten`) covers.
pub(crate) fn check(
    db: &dyn Db,
    seals: &Seals,
    forgotten: &crate::ledger::Forgotten,
) -> Result<Checked, Error> {
    use crate::ledger::Problem;
    let mut out = Checked::default();
    for kind in Kind::ALL {
        let mut all: std::collections::BTreeSet<String> = keys(db, kind)?.into_iter().collect();
        for (k, key) in seals.latest.keys() {
            if *k == kind.name() {
                all.insert(key.clone());
            }
        }
        for key in all {
            let now = canonical(db, kind, &key)?;
            let hash = sha256_hex(now.text.as_bytes());
            let empty = now.rows == 0;
            let problem = |seq: Option<u64>, detail: &'static str| Problem::Row {
                table: kind.name().to_owned(),
                key: key.clone(),
                seq,
                detail,
            };
            match seals.latest.get(&(kind.name(), key.clone())) {
                None => {
                    out.problem = Some(problem(
                        None,
                        "isn't in the ledger (added outside helmlock)",
                    ));
                    return Ok(out);
                }
                Some((sealed, seq, _))
                    if *sealed != hash
                        && empty
                        && seals
                            .sessions
                            .get(&(kind.name(), key.clone()))
                            .and_then(|s| forgotten.get(s))
                            .is_some_and(|at| at > seq) =>
                {
                    out.pruned += 1;
                }
                Some((sealed, seq, _)) if *sealed != hash => {
                    // Nothing in a local store deletes events, so findings
                    // that vanished with their event were deleted too (this
                    // used to pass as "deleted with its session"; found by
                    // the protect e2e tests).
                    let event_gone = kind == Kind::Findings
                        && empty
                        && db
                            .query_one(
                                "SELECT 1 FROM events WHERE id = ?1",
                                &[key.as_str().into()],
                            )?
                            .is_none();
                    // A Postgres store applies per-organization retention,
                    // which deletes old sessions with their events and
                    // findings: that's pruning, not tampering.
                    if event_gone && db.dialect() == crate::db::Dialect::Postgres {
                        continue;
                    }
                    out.problem = Some(problem(
                        Some(*seq),
                        match (empty, event_gone) {
                            (true, true) => "was deleted, with its event",
                            (true, false) => "was deleted",
                            _ => "was modified",
                        },
                    ));
                    return Ok(out);
                }
                Some((_, _, backfill)) => {
                    if !empty {
                        out.rows += 1;
                        out.backfilled += u64::from(*backfill);
                    }
                }
            }
        }
    }
    Ok(out)
}
