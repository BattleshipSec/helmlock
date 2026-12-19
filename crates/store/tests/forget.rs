//! Forgetting sessions (`helmlock forget`, local retention): the data goes,
//! a signed deletion record is chained, `verify` still passes, and deletions
//! without such a record still fail.

use std::path::{Path, PathBuf};

use helmlock_core::ledger::{FORGET_SOURCE, Forgetting, LedgerRecord, signing_key_from_seed};
use helmlock_ingest::ClaudeCodeAdapter;
use helmlock_store::forget::Reason;
use helmlock_store::ledger::Problem;
use helmlock_store::{DataDir, IngestWriter, Store, forget, ledger, retention};

type R<T = ()> = Result<T, Box<dyn std::error::Error>>;

const GONE: &str = "sess-normal";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ingest/tests/fixtures/projects")
}

fn import(store: &mut Store) -> R {
    let mut w = IngestWriter::new(store);
    ClaudeCodeAdapter::new(fixtures()).poll(&mut w)?;
    w.checkpoint()?;
    Ok(())
}

fn setup() -> R<(tempfile::TempDir, DataDir, Store)> {
    let tmp = tempfile::tempdir()?;
    let dd = DataDir::at(tmp.path().join("data"));
    let mut store = Store::open_data_dir(&dd)?;
    import(&mut store)?;
    Ok((tmp, dd, store))
}

fn n(store: &Store, sql: &str, session: &str) -> R<i64> {
    Ok(store.conn().query_row(sql, [session], |r| r.get(0))?)
}

const EVENTS: &str = "SELECT count(*) FROM events WHERE session_id = ?1";
const FINDINGS: &str =
    "SELECT count(*) FROM risk_tags t JOIN events e ON e.id = t.event_id WHERE e.session_id = ?1";
const RECORDS: &str = "SELECT count(*) FROM ledger WHERE json_extract(record, '$.session') = ?1";
/// Raw blobs of a session's ledger records that are still stored.
const RAW_LEFT: &str = "SELECT count(*) FROM ledger l JOIN blobs b ON b.hash = l.raw_blob
                        WHERE json_extract(l.record, '$.session') = ?1";

#[test]
fn forgetting_deletes_the_session_and_verify_still_passes() -> R {
    let (_tmp, _dd, mut store) = setup()?;
    assert!(n(&store, EVENTS, GONE)? > 0);
    let findings = n(&store, FINDINGS, GONE)?;
    let records = n(&store, RECORDS, GONE)?;
    assert!(records > 0);
    let others = n(
        &store,
        "SELECT count(*) FROM events WHERE session_id <> ?1",
        GONE,
    )?;
    assert_eq!(store.verify()?.problem, None);

    let r = store.forget_sessions(&[GONE.to_owned(), "no-such".to_owned()], Reason::User, 1)?;
    assert_eq!(r.sessions, 1);
    assert!(r.events > 0 && r.blobs > 0);
    assert_eq!(r.records, u64::try_from(records)?);

    // Its rows and raw records are gone; everything else is untouched.
    for sql in [
        EVENTS,
        FINDINGS,
        RAW_LEFT,
        "SELECT count(*) FROM sessions WHERE id = ?1",
        "SELECT count(*) FROM file_touches WHERE session_id = ?1",
        "SELECT count(*) FROM secret_sightings WHERE session_id = ?1",
        "SELECT count(*) FROM decisions WHERE session_id = ?1",
        "SELECT count(*) FROM message_usage WHERE session_id = ?1",
        "SELECT count(*) FROM events_fts WHERE session_id = ?1",
    ] {
        assert_eq!(n(&store, sql, GONE)?, 0, "{sql}");
    }
    assert_eq!(
        n(
            &store,
            "SELECT count(*) FROM events WHERE session_id <> ?1",
            GONE
        )?,
        others
    );
    // The chain still verifies: the content is pruned, by a signed record.
    let v = store.verify()?;
    assert_eq!(v.problem, None, "{v:?}");
    assert_eq!(v.deletions, 1);
    assert_eq!(v.sessions_forgotten, 1);
    assert!(v.blobs_pruned >= u64::try_from(records)?);
    assert!(v.rows_pruned >= u64::from(findings > 0));
    assert_eq!(v.uncovered, 0, "a checkpoint covers the deletion record");
    // Forgetting it again does nothing (and chains nothing).
    let before = n(&store, "SELECT count(*) FROM ledger WHERE ?1 = ?1", "")?;
    assert_eq!(
        store
            .forget_sessions(&[GONE.to_owned()], Reason::User, 2)?
            .sessions,
        0
    );
    assert_eq!(
        n(&store, "SELECT count(*) FROM ledger WHERE ?1 = ?1", "")?,
        before
    );
    Ok(())
}

#[test]
fn a_forgotten_session_is_not_imported_again() -> R {
    let (_tmp, _dd, mut store) = setup()?;
    store.forget_sessions(&[GONE.to_owned()], Reason::User, 1)?;
    // Re-read every transcript from the start.
    store.conn().execute("DELETE FROM ingest_cursors", [])?;
    import(&mut store)?;
    assert_eq!(n(&store, EVENTS, GONE)?, 0);
    assert_eq!(n(&store, RAW_LEFT, GONE)?, 0);
    assert_eq!(store.verify()?.problem, None);
    Ok(())
}

#[test]
fn an_unrecorded_deletion_still_fails() -> R {
    let (_tmp, _dd, mut store) = setup()?;
    // A recorded deletion of one session doesn't cover another.
    store.forget_sessions(&["sess-edits".to_owned()], Reason::User, 1)?;
    assert_eq!(store.verify()?.problem, None);
    store.conn().execute(
        "DELETE FROM blobs WHERE hash = (SELECT raw_blob FROM ledger
           WHERE json_extract(record, '$.session') = ?1 ORDER BY seq LIMIT 1)",
        [GONE],
    )?;
    assert!(
        matches!(store.verify()?.problem, Some(Problem::MissingBlob { .. })),
        "{:?}",
        store.verify()?.problem
    );
    Ok(())
}

#[test]
fn deleting_a_session_by_hand_still_fails() -> R {
    let (_tmp, _dd, store) = setup()?;
    store
        .conn()
        .execute("DELETE FROM sessions WHERE id = ?1", [GONE])?;
    store.conn().execute(
        "DELETE FROM blobs WHERE hash IN (SELECT raw_blob FROM ledger
           WHERE json_extract(record, '$.session') = ?1)",
        [GONE],
    )?;
    assert!(store.verify()?.problem.is_some());
    Ok(())
}

#[test]
fn a_forged_deletion_record_fails() -> R {
    let (_tmp, _dd, store) = setup()?;
    // Signed with some other key: anyone can append a row, not sign one.
    let chain_id: String = store.conn().query_row(
        "SELECT value FROM meta WHERE key = 'ledger_chain_id'",
        [],
        |r| r.get(0),
    )?;
    let f = Forgetting::sign(
        &signing_key_from_seed(&[9u8; 32]),
        &chain_id,
        "user",
        vec![GONE.to_owned()],
        (0, 0),
        1,
    )?;
    let text = f.canonical()?;
    let hash = helmlock_core::ids::sha256_hex(text.as_bytes());
    store.conn().execute(
        "INSERT INTO blobs (hash, codec, size, data) VALUES (?1, 'raw', ?2, ?3)",
        rusqlite::params![hash, text.len() as i64, text.as_bytes()],
    )?;
    let head = ledger::head(store.conn())?;
    ledger::append(
        store.conn(),
        &head,
        LedgerRecord {
            v: 0,
            seq: 0,
            ts: 1,
            source: FORGET_SOURCE.to_owned(),
            origin: "forget/user".to_owned(),
            line: None,
            session: None,
            raw: hash,
            blobs: vec![],
            events: vec![],
        },
    )?;
    store
        .conn()
        .execute("DELETE FROM sessions WHERE id = ?1", [GONE])?;
    assert!(matches!(
        store.verify()?.problem,
        Some(Problem::BadDeletion {
            reason: "invalid signature",
            ..
        })
    ));
    Ok(())
}

#[test]
fn retention_forgets_old_sessions_only() -> R {
    let (_tmp, dd, mut store) = setup()?;
    let total = store.session_count()?;
    assert!(total > 1);
    // No setting: nothing happens.
    assert_eq!(retention::apply(&mut store, &dd, i64::MAX / 2)?, None);
    retention::set_keep_days(&dd, Some(30))?;
    assert_eq!(retention::keep_days(&dd)?, Some(30));
    // Right after the sessions: everything is recent.
    let newest: i64 = store.conn().query_row(
        "SELECT MAX(COALESCE(ended_at, started_at, updated_at)) FROM sessions",
        [],
        |r| r.get(0),
    )?;
    let r = retention::apply(&mut store, &dd, newest)?.ok_or("set")?;
    assert_eq!(r.sessions, 0);
    assert_eq!(store.session_count()?, total);
    // Long after: all of them go, by one signed record.
    let r = retention::apply(&mut store, &dd, newest + 31 * 86_400_000)?.ok_or("set")?;
    assert_eq!(r.sessions, u64::try_from(total)?);
    assert_eq!(store.session_count()?, 0);
    let v = store.verify()?;
    assert_eq!(v.problem, None, "{v:?}");
    assert_eq!(v.deletions, 1);
    // Retention doesn't stop a session's later activity from being recorded.
    store.conn().execute("DELETE FROM ingest_cursors", [])?;
    import(&mut store)?;
    assert_eq!(store.session_count()?, total);
    retention::set_keep_days(&dd, None)?;
    assert_eq!(retention::keep_days(&dd)?, None);
    Ok(())
}

#[test]
fn project_sessions_and_storage() -> R {
    let (_tmp, dd, mut store) = setup()?;
    let ids = store.sessions_in_project("/tmp/demo/")?;
    assert_eq!(ids.len() as i64, store.session_count()?);
    let before = forget::storage(store.conn(), &dd)?;
    assert!(before.database_bytes > 0 && before.blob_bytes > 0);
    assert_eq!(before.sessions as i64, store.session_count()?);
    store.forget_sessions(&ids, Reason::User, 1)?;
    let after = forget::storage(store.conn(), &dd)?;
    assert_eq!(after.sessions, 0);
    assert_eq!(after.forgotten_sessions, before.sessions);
    assert!(after.blob_bytes < before.blob_bytes);
    assert_eq!(store.verify()?.problem, None);
    Ok(())
}
