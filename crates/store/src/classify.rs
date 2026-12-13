//! Data classification at import (detection v2, D2): `classes` and `origin`
//! for each event, from `helmlock_core::classify`, saved in the `events`
//! table. Events stored before migration 0013 are classified once by
//! [`backfill`].

use helmlock_core::classify::{self, Call, Classification, Facts};
use helmlock_core::{Event, EventKind};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;

use crate::Error;

/// The call a tool result answers: kind, tool, input and file path.
type ParentRow = (String, Option<String>, Option<String>, Option<String>);

fn parent_of(conn: &Connection, parent_id: Option<&str>) -> Result<Option<ParentRow>, Error> {
    let Some(id) = parent_id else {
        return Ok(None);
    };
    Ok(conn
        .prepare_cached(
            "SELECT kind, tool_name, input_preview, file_path FROM events WHERE id = ?1",
        )?
        .query_row([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .optional()?)
}

fn secret_found(conn: &Connection, event_id: &str) -> Result<bool, Error> {
    Ok(conn
        .prepare_cached("SELECT 1 FROM secret_sightings WHERE event_id = ?1 LIMIT 1")?
        .query_row([event_id], |_| Ok(()))
        .optional()?
        .is_some())
}

fn save(conn: &Connection, id: &str, c: &Classification) -> Result<(), Error> {
    let classes: Vec<&str> = c.classes.iter().map(|x| x.as_str()).collect();
    conn.prepare_cached("UPDATE events SET classes = ?2, origin = ?3 WHERE id = ?1")?
        .execute(params![
            id,
            (!classes.is_empty()).then(|| serde_json::to_string(&classes).unwrap_or_default()),
            c.origin.map(|o| o.as_str()),
        ])?;
    Ok(())
}

/// Classify a just-imported event (after its secret sightings are recorded)
/// and save the result.
pub(crate) fn apply(
    conn: &Connection,
    e: &Event,
    project: Option<&str>,
) -> Result<Classification, Error> {
    let parent = parent_of(conn, e.parent_id.as_ref().map(|p| p.as_str()))?;
    let parent_input: Option<Value> = parent
        .as_ref()
        .and_then(|p| p.2.as_deref())
        .and_then(|s| serde_json::from_str(s).ok());
    let parent_call = parent.as_ref().and_then(|p| {
        Some(Call {
            kind: EventKind::parse(&p.0)?,
            tool_name: p.1.as_deref(),
            input: parent_input.as_ref(),
            file_path: p.3.as_deref(),
        })
    });
    let c = classify::classify(&Facts {
        kind: e.kind,
        call: Call {
            kind: e.kind,
            tool_name: e.tool_name.as_deref(),
            input: e.input.as_ref(),
            file_path: e.file.as_ref().map(|f| f.path.as_str()),
        },
        parent: parent_call,
        has_output: e.output.is_some(),
        project,
        secret_found: secret_found(conn, e.id.as_str())?,
        // Personal data worth flagging (a checked number, or contact
        // details in bulk) in what the agent read or sent.
        pii_found: e
            .output
            .as_ref()
            .map(|o| o.preview.as_str())
            .or(e.text.as_deref())
            .is_some_and(|t| helmlock_core::pii::significant(t).is_some())
            || helmlock_core::secrets::outbound(e.kind, e.tool_name.as_deref(), e.input.as_ref())
                .is_some_and(|(_, t)| helmlock_core::pii::significant(&t).is_some()),
    });
    save(conn, e.id.as_str(), &c)?;
    Ok(c)
}

const BATCH: i64 = 5_000;
/// Marker stored in `meta.classification` once the backfill completed.
const VERSION: &str = "1";

/// Classify events stored before migration 0013, once per database.
pub(crate) fn backfill(conn: &Connection) -> Result<u64, Error> {
    let done: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'classification'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if done.as_deref() == Some(VERSION) {
        return Ok(0);
    }
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let r = run(conn).and_then(|n| {
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('classification', ?1)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            [VERSION],
        )?;
        Ok(n)
    });
    match r {
        Ok(n) => {
            conn.execute_batch("COMMIT")?;
            Ok(n)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

type Row = (
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    bool,
    Option<String>,
);

fn run(conn: &Connection) -> Result<u64, Error> {
    let mut total = 0u64;
    let mut after = String::new();
    loop {
        // Keyset pagination: every event once, classified or not (origin
        // stays NULL for errors and system notices).
        let rows: Vec<Row> = conn
            .prepare_cached(
                "SELECT e.id, e.kind, e.tool_name, e.input_preview, e.file_path, e.parent_id,
                        e.output_preview IS NOT NULL OR e.output_blob IS NOT NULL, s.project_path
                 FROM events e LEFT JOIN sessions s ON s.id = e.session_id
                 WHERE e.id > ?1 ORDER BY e.id LIMIT ?2",
            )?
            .query_map(params![after, BATCH], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            })?
            .collect::<Result<_, _>>()?;
        let Some(last) = rows.last() else {
            return Ok(total);
        };
        after = last.0.clone();
        for (id, kind, tool, input, file, parent_id, has_output, project) in rows {
            let Some(kind) = EventKind::parse(&kind) else {
                continue;
            };
            let input: Option<Value> = input.and_then(|s| serde_json::from_str(&s).ok());
            let parent = parent_of(conn, parent_id.as_deref())?;
            let parent_input: Option<Value> = parent
                .as_ref()
                .and_then(|p| p.2.as_deref())
                .and_then(|s| serde_json::from_str(s).ok());
            let parent_call = parent.as_ref().and_then(|p| {
                Some(Call {
                    kind: EventKind::parse(&p.0)?,
                    tool_name: p.1.as_deref(),
                    input: parent_input.as_ref(),
                    file_path: p.3.as_deref(),
                })
            });
            let c = classify::classify(&Facts {
                kind,
                call: Call {
                    kind,
                    tool_name: tool.as_deref(),
                    input: input.as_ref(),
                    file_path: file.as_deref(),
                },
                parent: parent_call,
                has_output,
                project: project.as_deref(),
                secret_found: secret_found(conn, &id)?,
                pii_found: false,
            });
            save(conn, &id, &c)?;
            total += 1;
        }
    }
}
