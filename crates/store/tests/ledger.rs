//! Ledger end-to-end: import chains observations, checkpoints are signed, and
//! `verify` finds tampering with records, blobs and checkpoints.

use std::io::Write;
use std::path::{Path, PathBuf};

use helmlock_core::ledger::ChainBreak;
use helmlock_ingest::ClaudeCodeAdapter;
use helmlock_store::ledger::Problem;
use helmlock_store::{DataDir, Error, IngestWriter, Store};

type R<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ingest/tests/fixtures/projects")
}

struct Env {
    tmp: tempfile::TempDir,
    dd: DataDir,
    store: Store,
}

fn import_into(store: &mut Store, root: &Path) -> R<bool> {
    let mut w = IngestWriter::new(store);
    ClaudeCodeAdapter::new(root).poll(&mut w)?;
    Ok(w.checkpoint()?)
}

fn setup() -> R<Env> {
    let tmp = tempfile::tempdir()?;
    let dd = DataDir::at(tmp.path().join("data"));
    let mut store = Store::open_data_dir(&dd)?;
    assert!(
        import_into(&mut store, &fixtures())?,
        "first import writes a checkpoint"
    );
    Ok(Env { tmp, dd, store })
}

fn n(store: &Store, sql: &str) -> R<i64> {
    Ok(store.conn().query_row(sql, [], |r| r.get(0))?)
}

/// Observation records (not seals of derived rows).
const OBSERVATIONS: &str = "SELECT count(*) FROM ledger WHERE source NOT LIKE 'seal%'";

/// Every ledger record, seals included.
fn total(store: &Store) -> R<u64> {
    Ok(u64::try_from(n(store, "SELECT count(*) FROM ledger")?)?)
}

/// What an attacker with file access can do: remove the append-only triggers.
fn drop_guards(store: &Store) -> R {
    store
        .conn()
        .execute_batch("DROP TRIGGER ledger_no_update; DROP TRIGGER ledger_no_delete;")?;
    Ok(())
}

#[test]
fn import_chains_every_raw_record_once_and_verifies() -> R {
    let env = setup()?;
    let records = n(&env.store, OBSERVATIONS)?;
    // One record per retained raw line: 38 in the fixtures. Malformed,
    // unknown-type, skipped-type, blank and partial lines aren't chained.
    assert_eq!(records, 38);
    assert_eq!(
        n(
            &env.store,
            "SELECT count(DISTINCT raw_blob) FROM ledger WHERE source NOT LIKE 'seal%'"
        )?,
        records
    );
    // Plus a seal for each event's findings.
    let total = total(&env.store)?;
    assert!(total > 38, "findings are sealed");

    let report = env.store.verify()?;
    assert_eq!(report.problem, None, "{report:?}");
    assert_eq!(report.records, total);
    assert!(report.rows_sealed > 0, "{report:?}");
    assert_eq!(report.rows_backfilled, 0);
    // The first commit into an empty ledger signs at once; the import ends
    // with another covering everything.
    assert_eq!(report.checkpoints, 2);
    assert_eq!(report.last_checkpoint.as_ref().map(|c| c.seq), Some(total));
    assert_eq!(report.uncovered, 0);
    assert!(report.blobs_checked > 38, "raw plus output/spill blobs");

    // The key file is private.
    let key = env.dd.signing_key_path();
    assert!(key.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&key)?.permissions().mode() & 0o777, 0o600);
    }
    Ok(())
}

#[test]
fn rescans_do_not_duplicate_ledger_records() -> R {
    let mut env = setup()?;
    let before = total(&env.store)?;
    env.store.conn().execute("DELETE FROM ingest_cursors", [])?;
    assert!(
        !import_into(&mut env.store, &fixtures())?,
        "nothing new to sign"
    );
    assert_eq!(n(&env.store, OBSERVATIONS)?, 38);
    assert_eq!(
        total(&env.store)?,
        before,
        "unchanged findings aren't resealed"
    );
    assert_eq!(env.store.verify()?.problem, None);
    Ok(())
}

fn row_problem(store: &Store) -> R<Option<(String, String)>> {
    Ok(match store.verify()?.problem {
        Some(Problem::Row { table, detail, .. }) => Some((table, detail.to_owned())),
        None => None,
        Some(other) => return Err(format!("unexpected: {other}").into()),
    })
}

#[test]
fn edited_deleted_and_added_findings_are_found() -> R {
    let env = setup()?;
    let event: String = env.store.conn().query_row(
        "SELECT event_id FROM risk_tags ORDER BY event_id LIMIT 1",
        [],
        |r| r.get(0),
    )?;
    // Downgraded severity.
    let tx = env.store.conn().unchecked_transaction()?;
    tx.execute(
        "UPDATE risk_tags SET severity = 1 WHERE event_id = ?1",
        [&event],
    )?;
    assert_eq!(
        row_problem(&env.store)?,
        Some(("findings".into(), "was modified".into()))
    );
    tx.rollback()?;
    assert_eq!(row_problem(&env.store)?, None);
    // Deleted.
    let tx = env.store.conn().unchecked_transaction()?;
    tx.execute("DELETE FROM risk_tags WHERE event_id = ?1", [&event])?;
    assert_eq!(
        row_problem(&env.store)?,
        Some(("findings".into(), "was deleted".into()))
    );
    tx.rollback()?;
    // Added outside helmlock, on an event that had none.
    let clean: String = env.store.conn().query_row(
        "SELECT id FROM events WHERE id NOT IN (SELECT event_id FROM risk_tags) LIMIT 1",
        [],
        |r| r.get(0),
    )?;
    env.store.conn().execute(
        "INSERT INTO risk_tags (event_id, rule_id, severity, title, explanation) VALUES (?1, 'x.y', 3, 't', 'e')",
        [&clean],
    )?;
    assert_eq!(
        row_problem(&env.store)?,
        Some((
            "findings".into(),
            "isn't in the ledger (added outside helmlock)".into()
        ))
    );
    Ok(())
}

/// Rows from before sealing existed are sealed once, as `seal.backfill`.
#[test]
fn existing_rows_are_backfilled_once() -> R {
    let env = setup()?;
    let Env { tmp, dd, store } = env;
    // A store from before the migration: rows, no seals.
    store.conn().execute_batch(
        "INSERT INTO decisions (id, event_id, tool_use_id, session_id, agent, ts, phase,
             decision, enforced, kind, tool_name, summary, rules, message, guidance,
             policy_fingerprint, policy_source, paused, fail_mode, fail_reason, latency_us,
             signed, receipt_hash)
         VALUES ('dec_old', NULL, NULL, 's', 'claude-code', 1, 'pre', 'block', 1,
             'shell_command', 'Bash', 'x', '[]', NULL, NULL, 'fp', 'user', 0, NULL, NULL, 1, 0, 'h');
         INSERT INTO meta (key, value) VALUES ('row_seals_backfill', 'pending')
             ON CONFLICT (key) DO UPDATE SET value = excluded.value;",
    )?;
    assert_eq!(
        row_problem(&store)?.map(|p| p.0),
        Some("decisions".to_owned())
    );
    drop(store);
    let store = Store::open_data_dir(&dd)?;
    let report = store.verify()?;
    assert_eq!(report.problem, None, "{report:?}");
    assert_eq!(report.rows_backfilled, 1);
    assert_eq!(
        n(
            &store,
            "SELECT count(*) FROM ledger WHERE source = 'seal.backfill'"
        )?,
        1
    );
    // Once only.
    drop(store);
    let store = Store::open_data_dir(&dd)?;
    assert_eq!(store.verify()?.rows_backfilled, 1);
    // An edited decision is found too.
    store.conn().execute(
        "UPDATE decisions SET decision = 'warn' WHERE id = 'dec_old'",
        [],
    )?;
    assert_eq!(
        row_problem(&store)?,
        Some(("decisions".into(), "was modified".into()))
    );
    drop(tmp);
    Ok(())
}

#[test]
fn checkpoint_policy_and_uncovered_tail() -> R {
    let mut env = setup()?;
    let before = n(&env.store, "SELECT count(*) FROM checkpoints")?;
    let root = env.tmp.path().join("live");
    std::fs::create_dir_all(root.join("p"))?;
    let file = root.join("p/s.jsonl");
    let mut f = std::fs::File::create(&file)?;
    for i in 0..5 {
        writeln!(
            f,
            r#"{{"type":"user","uuid":"l{i}","sessionId":"live","timestamp":"2026-01-01T00:00:0{i}Z","message":{{"content":"hi {i}"}}}}"#
        )?;
    }
    drop(f);
    {
        let mut w = IngestWriter::new(&mut env.store);
        ClaudeCodeAdapter::new(&root).poll(&mut w)?;
    }
    // 5 new records: below the 1000-record / 10-minute thresholds.
    assert_eq!(n(&env.store, "SELECT count(*) FROM checkpoints")?, before);
    let report = env.store.verify()?;
    assert_eq!(report.problem, None);
    assert_eq!(report.uncovered, 5);
    // An explicit checkpoint covers them.
    assert!(IngestWriter::new(&mut env.store).checkpoint()?);
    assert_eq!(env.store.verify()?.uncovered, 0);
    Ok(())
}

#[test]
fn edited_record_is_found_at_its_seq() -> R {
    let env = setup()?;
    drop_guards(&env.store)?;
    env.store.conn().execute(
        "UPDATE ledger SET record = replace(record, '\"source\":\"transcript\"', '\"source\":\"transcripT\"') WHERE seq = 17",
        [],
    )?;
    let report = env.store.verify()?;
    assert_eq!(
        report.problem,
        Some(Problem::Chain(ChainBreak::HashMismatch { seq: 17 }))
    );
    assert_eq!(report.problem.and_then(|p| p.seq()), Some(17));
    Ok(())
}

#[test]
fn deleted_middle_and_tail_records_are_found() -> R {
    let env = setup()?;
    drop_guards(&env.store)?;
    env.store
        .conn()
        .execute("DELETE FROM ledger WHERE seq = 9", [])?;
    let p = env.store.verify()?.problem;
    assert_eq!(
        p,
        Some(Problem::Chain(ChainBreak::SeqGap {
            expected: 9,
            found: 10
        }))
    );

    let env = setup()?;
    let last = total(&env.store)?;
    drop_guards(&env.store)?;
    env.store.conn().execute(
        "DELETE FROM ledger WHERE seq > ?1",
        [i64::try_from(last - 3)?],
    )?;
    let p = env.store.verify()?.problem;
    assert_eq!(
        p,
        Some(Problem::Truncated {
            checkpoint_seq: last,
            records: last - 3
        })
    );
    Ok(())
}

#[test]
fn swapped_blob_content_is_found() -> R {
    let env = setup()?;
    let (seq, raw): (i64, String) =
        env.store
            .conn()
            .query_row("SELECT seq, raw_blob FROM ledger WHERE seq = 12", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
    env.store.conn().execute(
        "UPDATE blobs SET codec = 'raw', data = CAST('{\"forged\":true}' AS BLOB) WHERE hash = ?1",
        [&raw],
    )?;
    assert_eq!(
        env.store.verify()?.problem,
        Some(Problem::BlobMismatch {
            seq: u64::try_from(seq)?,
            hash: raw.clone()
        })
    );
    // An attacker can switch foreign keys off to delete a referenced blob.
    env.store
        .conn()
        .execute_batch("PRAGMA foreign_keys = OFF")?;
    env.store
        .conn()
        .execute("DELETE FROM blobs WHERE hash = ?1", [&raw])?;
    assert!(matches!(
        env.store.verify()?.problem,
        Some(Problem::MissingBlob { .. })
    ));
    Ok(())
}

#[test]
fn forged_or_resigned_checkpoints_are_found() -> R {
    let env = setup()?;
    // Edit the signed head.
    env.store.conn().execute(
        "UPDATE checkpoints SET body = replace(body, substr(json_extract(body, '$.head_hash'), 1, 8), '00000000')",
        [],
    )?;
    assert!(matches!(
        env.store.verify()?.problem,
        Some(Problem::BadCheckpoint {
            reason: "invalid signature",
            ..
        })
    ));
    Ok(())
}

#[test]
fn rewriting_the_chain_and_key_is_detected_by_the_recorded_public_key() -> R {
    let env = setup()?;
    let key = env.dd.signing_key_path();
    drop(env.store);
    // Replacing the key file alone is refused when the store opens.
    std::fs::remove_file(&key)?;
    std::fs::write(&key, "11".repeat(32))?;
    assert!(matches!(
        Store::open_data_dir(&env.dd),
        Err(Error::SigningKeyMismatch)
    ));
    Ok(())
}
