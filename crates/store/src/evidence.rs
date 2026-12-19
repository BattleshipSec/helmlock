//! Evidence bundles (Phase C, C9): one signed JSON file that proves what
//! helmlock recorded for a session or a time range, verifiable offline by
//! `helmlock-verify` or `verify.html` without a helmlock install. The format
//! is `docs/evidence-format.md`.
//!
//! A bundle carries a **contiguous** run of ledger records, from the first
//! record in scope up to a signed checkpoint at or after the last one, so
//! deletion, reordering, editing and truncation all show. Receipts are
//! included as their raw spool lines: each must hash to a record in that
//! run, and `ask`/`block`/approval receipts also carry their own signature.
//! Format 2 adds findings, taken from each event's latest seal in the run
//! (`crate::seal`), so a verifier can check them against the chain.

use ed25519_dalek::{Signer, SigningKey};
use helmlock_core::ids::sha256_hex;
use helmlock_core::jcs;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use crate::Error;

pub const FORMAT: &str = "helmlock-evidence";
pub const VERSION: u64 = 2;

/// What a bundle covers.
#[derive(Debug, Clone)]
pub enum Scope {
    Session(String),
    Range { from: i64, to: i64 },
}

fn section_hash(v: &Value) -> Result<String, Error> {
    let c = jcs::canonicalize(v).map_err(|e| Error::Ledger(e.to_string()))?;
    Ok(sha256_hex(c.as_bytes()))
}

/// Build and sign a bundle. Needs a checkpoint at or after the scope's last
/// record (`Store::force_checkpoint` first).
pub fn build(conn: &Connection, key: &SigningKey, scope: &Scope, now: i64) -> Result<Value, Error> {
    // The ledger seqs in scope.
    let (lo, hi): (Option<i64>, Option<i64>) = match scope {
        Scope::Session(id) => conn.query_row(
            "SELECT min(seq), max(seq) FROM ledger WHERE json_extract(record, '$.session') = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?,
        Scope::Range { from, to } => conn.query_row(
            "SELECT min(seq), max(seq) FROM ledger WHERE ts BETWEEN ?1 AND ?2",
            params![from, to],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?,
    };
    let (Some(lo), Some(hi)) = (lo, hi) else {
        return Err(Error::Ledger("nothing was recorded in that scope".into()));
    };
    // Extend to the first checkpoint at or after `hi`.
    let cover: Option<(i64, String)> = conn
        .query_row(
            "SELECT seq, body FROM checkpoints WHERE seq >= ?1 ORDER BY seq LIMIT 1",
            [hi],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok();
    let Some((end, _)) = cover else {
        return Err(Error::Ledger(
            "no signed checkpoint covers the end of that scope yet".into(),
        ));
    };
    let mut ledger = Vec::new();
    let mut raws = std::collections::BTreeSet::new();
    let mut event_ids = std::collections::BTreeSet::new();
    let mut sessions = std::collections::BTreeSet::new();
    {
        let mut s = conn.prepare("SELECT seq, record, prev_hash, hash FROM ledger WHERE seq BETWEEN ?1 AND ?2 ORDER BY seq")?;
        let rows = s.query_map(params![lo, end], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            let (seq, record, prev, hash) = row?;
            if let Ok(rec) = serde_json::from_str::<Value>(&record) {
                if let Some(r) = rec["raw"].as_str() {
                    raws.insert(r.to_owned());
                }
                for e in rec["events"].as_array().into_iter().flatten() {
                    if let Some(e) = e.as_str() {
                        event_ids.insert(e.to_owned());
                    }
                }
                if let Some(s) = rec["session"].as_str() {
                    sessions.insert(s.to_owned());
                }
            }
            ledger.push(json!({ "seq": seq, "record": record, "prev_hash": prev, "hash": hash }));
        }
    }
    let first_prev = ledger
        .first()
        .and_then(|r| r["prev_hash"].as_str())
        .unwrap_or_default()
        .to_owned();
    let checkpoints: Vec<Value> = conn
        .prepare("SELECT body FROM checkpoints WHERE seq BETWEEN ?1 AND ?2 ORDER BY seq")?
        .query_map(params![lo, end], |r| r.get::<_, String>(0))?
        .filter_map(|b| b.ok().and_then(|b| serde_json::from_str(&b).ok()))
        .collect();
    // Receipts in the run: their raw spool lines (from the blob store).
    let mut receipts = Vec::new();
    for raw in &raws {
        if let Some(bytes) = crate::ingest::read_blob(conn, raw)?
            && let Ok(text) = String::from_utf8(bytes)
            && helmlock_core::policy::Receipt::from_line(text.as_bytes()).is_some()
        {
            receipts.push(Value::String(text));
        }
    }
    // Policies the receipts were decided under (fingerprints; the text when
    // it's the current policy, since older texts aren't kept).
    let mut fingerprints = std::collections::BTreeSet::new();
    for r in &receipts {
        if let Some(fp) = serde_json::from_str::<Value>(r.as_str().unwrap_or(""))
            .ok()
            .and_then(|v| v["policy"]["fingerprint"].as_str().map(str::to_owned))
        {
            fingerprints.insert(fp);
        }
    }
    let policies: Vec<Value> = fingerprints
        .into_iter()
        .map(|fp| json!({ "fingerprint": fp }))
        .collect();
    // Redacted events, for context (not part of what's proven).
    let mut events = Vec::new();
    {
        let mut s = conn.prepare(
            "SELECT id, session_id, ts, kind, tool_name, text_preview, input_preview, risk_max FROM events WHERE id = ?1",
        )?;
        for id in &event_ids {
            if let Ok(e) = s.query_row([id], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "session_id": r.get::<_, String>(1)?,
                    "ts": r.get::<_, i64>(2)?,
                    "kind": r.get::<_, String>(3)?,
                    "tool_name": r.get::<_, Option<String>>(4)?,
                    "text": r.get::<_, Option<String>>(5)?,
                    "input": r.get::<_, Option<String>>(6)?,
                    "risk_max": r.get::<_, i64>(7)?,
                }))
            }) {
                events.push(e);
            }
        }
    }
    let findings = Value::Array(findings(conn, lo, end, &event_ids)?);
    let ledger = Value::Array(ledger);
    let checkpoints = Value::Array(checkpoints);
    let receipts = Value::Array(receipts);
    let policies = Value::Array(policies);
    let events = Value::Array(events);
    let public = hex::encode(key.verifying_key().as_bytes());
    let manifest = json!({
        "format": FORMAT,
        "version": VERSION,
        "created": now,
        "scope": match scope {
            Scope::Session(id) => json!({ "session": id }),
            Scope::Range { from, to } => json!({ "from": from, "to": to }),
        },
        "product_version": helmlock_core::product::VERSION,
        "device_key": public,
        "chain": { "first_seq": lo, "last_seq": end, "first_prev_hash": first_prev },
        "sessions": sessions.into_iter().collect::<Vec<_>>(),
        "counts": {
            "records": ledger.as_array().map_or(0, Vec::len),
            "checkpoints": checkpoints.as_array().map_or(0, Vec::len),
            "receipts": receipts.as_array().map_or(0, Vec::len),
            "events": events.as_array().map_or(0, Vec::len),
            "findings": findings.as_array().map_or(0, Vec::len),
        },
        "sections": {
            "ledger": section_hash(&ledger)?,
            "checkpoints": section_hash(&checkpoints)?,
            "receipts": section_hash(&receipts)?,
            "policies": section_hash(&policies)?,
            "events": section_hash(&events)?,
            "findings": section_hash(&findings)?,
        },
    });
    let signed = jcs::canonicalize(&manifest).map_err(|e| Error::Ledger(e.to_string()))?;
    let sig = key.sign(signed.as_bytes());
    Ok(json!({
        "manifest": manifest,
        "signature": {
            "key_id": helmlock_core::ledger::key_id(&key.verifying_key()),
            "ed25519": hex::encode(sig.to_bytes()),
        },
        "ledger": ledger,
        "checkpoints": checkpoints,
        "receipts": receipts,
        "policies": policies,
        "events": events,
        "findings": findings,
        "public_keys": { "device": public },
    }))
}

/// Severity labels by rank (the `risk_tags.severity` column).
const SEVERITIES: [&str; 6] = ["none", "info", "low", "medium", "high", "critical"];

/// One finding as a bundle carries it. `seal` is the raw hash of the seal
/// record in the run that the finding's event's rows came from (null for
/// rows never sealed); `redacted` says redaction changed the title or
/// explanation, so the seal can't be recomputed from the bundle.
fn finding(event_id: &str, ts: Option<i64>, row: &Value, seal: Option<&str>) -> Value {
    let text = |k: &str| row[k].as_str().unwrap_or_default().to_owned();
    let (title, explanation) = (text("title"), text("explanation"));
    let red_title = helmlock_core::preview::redact(&title).into_owned();
    let red_expl = helmlock_core::preview::redact(&explanation).into_owned();
    let redacted = red_title != title || red_expl != explanation;
    let controls: Value = row["controls"]
        .as_str()
        .and_then(|c| serde_json::from_str(c).ok())
        .unwrap_or_else(|| json!([]));
    let severity = row["severity"]
        .as_i64()
        .and_then(|r| usize::try_from(r).ok())
        .and_then(|r| SEVERITIES.get(r))
        .copied()
        .unwrap_or("none");
    json!({
        "event_id": event_id,
        "ts": ts,
        "rule_id": row["rule_id"],
        "title": red_title,
        "severity": severity,
        "controls": controls,
        "explanation": red_expl,
        "owasp_id": row["owasp_id"],
        "confidence": row["confidence"],
        "heuristic": row["heuristic"].as_i64().unwrap_or(0) != 0,
        "seal": seal,
        "redacted": redacted,
    })
}

/// The findings of the events in the run: for each event, the rows of its
/// latest seal in the run (`crate::seal`), else (never sealed) its current
/// rows.
fn findings(
    conn: &Connection,
    lo: i64,
    end: i64,
    event_ids: &std::collections::BTreeSet<String>,
) -> Result<Vec<Value>, Error> {
    let mut latest: std::collections::BTreeMap<String, String> = Default::default();
    {
        let mut s = conn.prepare(
            "SELECT record FROM ledger WHERE seq BETWEEN ?1 AND ?2 AND source LIKE 'seal%' ORDER BY seq",
        )?;
        let rows = s.query_map(params![lo, end], |r| r.get::<_, String>(0))?;
        for record in rows {
            let rec: Value = serde_json::from_str(&record?).unwrap_or_default();
            if let (Some(key), Some(raw)) = (
                rec["origin"]
                    .as_str()
                    .and_then(|o| o.strip_prefix("findings/")),
                rec["raw"].as_str(),
            ) {
                latest.insert(key.to_owned(), raw.to_owned());
            }
        }
    }
    let ts_of = |id: &str| -> Result<Option<i64>, Error> {
        Ok(conn
            .prepare_cached("SELECT ts FROM events WHERE id = ?1")?
            .query_row([id], |r| r.get(0))
            .optional()?)
    };
    let mut out = Vec::new();
    for id in event_ids {
        let ts = ts_of(id)?;
        if let Some(seal) = latest.get(id) {
            let Some(bytes) = crate::ingest::read_blob(conn, seal)? else {
                continue;
            };
            let doc: Value = serde_json::from_slice(&bytes).unwrap_or_default();
            for row in doc["rows"].as_array().into_iter().flatten() {
                out.push(finding(id, ts, row, Some(seal)));
            }
        } else {
            let now = crate::seal::canonical(conn, crate::seal::Kind::Findings, id)?;
            let doc: Value = serde_json::from_str(&now.text).unwrap_or_default();
            for row in doc["rows"].as_array().into_iter().flatten() {
                out.push(finding(id, ts, row, None));
            }
        }
    }
    Ok(out)
}
