//! Evidence bundles (Phase C, C9): a bundle exported by the store verifies
//! offline, and every kind of tampering is caught, even when the forger
//! re-signs with the device key (the chain and checkpoints still catch it).

use std::time::Instant;

use ed25519_dalek::Signer;
use helmlock_hooks::agents::AgentKind;
use helmlock_store::evidence::Scope;
use helmlock_store::{DataDir, IngestWriter, Store};
use serde_json::{Value, json};

type R<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Data {
    _tmp: tempfile::TempDir,
    dir: DataDir,
}

/// A session with two blocked actions (signed receipts) and a harmless one.
fn recorded() -> R<Data> {
    let tmp = tempfile::tempdir()?;
    let dir = DataDir::at(tmp.path().join("data"));
    // Opening the store creates the signing key the hook signs with.
    drop(Store::open_data_dir(&dir)?);
    std::fs::write(
        dir.root().join("rules.toml"),
        "[decisions]\n\"secret-read.ssh\" = \"block\"\n",
    )?;
    for (id, cmd) in [
        ("t1", "cat ~/.ssh/id_rsa"),
        ("t2", "ls -la"),
        ("t3", "cat ~/.ssh/id_ed25519"),
    ] {
        let p = json!({"session_id": "ev-1", "hook_event_name": "PreToolUse", "cwd": "/tmp/demo",
            "tool_name": "Bash", "tool_use_id": id, "tool_input": {"command": cmd}, "permission_mode": "default"});
        helmlock_hooks::run_for(
            AgentKind::ClaudeCode,
            &|_| None,
            Some(dir.root()),
            p.to_string().as_bytes(),
            1_790_000_000_000,
            Instant::now(),
        );
    }
    let mut store = Store::open_data_dir(&dir)?;
    {
        let mut w = IngestWriter::new(&mut store);
        helmlock_ingest::HookSpoolAdapter::new(dir.spool_dir()).poll(&mut w)?;
    }
    Ok(Data { _tmp: tmp, dir })
}

fn export(d: &Data) -> R<Value> {
    let mut store = Store::open_data_dir(&d.dir)?;
    Ok(store.evidence(&Scope::Session("ev-1".into()), 1_790_000_100_000)?)
}

/// What a forger with the device key could do: recompute every section
/// hash and re-sign the manifest.
fn resign(d: &Data, b: &mut Value) -> R {
    let key = helmlock_store::ledger::read_signing_key(&d.dir.signing_key_path()).ok_or("key")?;
    for name in [
        "ledger",
        "checkpoints",
        "receipts",
        "policies",
        "events",
        "findings",
    ] {
        let c = helmlock_core::jcs::canonicalize(&b[name])?;
        b["manifest"]["sections"][name] = json!(helmlock_core::ids::sha256_hex(c.as_bytes()));
    }
    let signed = helmlock_core::jcs::canonicalize(&b["manifest"])?;
    b["signature"]["ed25519"] = json!(hex::encode(key.sign(signed.as_bytes()).to_bytes()));
    Ok(())
}

#[test]
fn an_exported_bundle_verifies() -> R {
    let d = recorded()?;
    let b = export(&d)?;
    let r = helmlock_verify::verify(&b).map_err(|e| e.to_string())?;
    assert!(r.records >= 3, "{r:?}");
    assert!(r.receipts >= 2 && r.signed_receipts >= 2, "{r:?}");
    assert!(r.checkpoints >= 1);
    assert_eq!(r.sessions, ["ev-1"]);
    Ok(())
}

#[test]
fn tampering_is_caught() -> R {
    let d = recorded()?;
    let good = export(&d)?;
    let fails = |b: &Value| helmlock_verify::verify(b).err().unwrap_or_default();

    // Edited after signing, without re-signing.
    let mut b = good.clone();
    b["events"] = json!([]);
    assert!(fails(&b).contains("changed after signing"), "{}", fails(&b));

    // A record edited and everything re-signed: the chain breaks.
    let mut b = good.clone();
    let rec = b["ledger"][0]["record"]
        .as_str()
        .unwrap_or("")
        .replace("\"ev-1\"", "\"ev-2\"");
    b["ledger"][0]["record"] = json!(rec);
    resign(&d, &mut b)?;
    assert!(fails(&b).contains("was modified"), "{}", fails(&b));

    // A record deleted from the middle, re-signed.
    let mut b = good.clone();
    if let Some(l) = b["ledger"].as_array_mut() {
        l.remove(1);
    }
    resign(&d, &mut b)?;
    assert!(fails(&b).contains("missing"), "{}", fails(&b));

    // A receipt rewritten (block → observe), re-signed.
    let mut b = good.clone();
    let line = b["receipts"][0]
        .as_str()
        .unwrap_or("")
        .replace("\"block\"", "\"observe\"");
    b["receipts"][0] = json!(line);
    resign(&d, &mut b)?;
    assert!(
        fails(&b).contains("isn't part of the chain"),
        "{}",
        fails(&b)
    );

    // Truncated: the last records dropped, the manifest adjusted, re-signed.
    let mut b = good.clone();
    let last = b["manifest"]["chain"]["last_seq"].as_u64().unwrap_or(0);
    if let Some(l) = b["ledger"].as_array_mut() {
        l.pop();
    }
    b["manifest"]["chain"]["last_seq"] = json!(last - 1);
    resign(&d, &mut b)?;
    assert!(
        fails(&b).contains("no signed checkpoint covers"),
        "{}",
        fails(&b)
    );

    // Another key altogether.
    let mut b = good.clone();
    let other = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    b["manifest"]["device_key"] = json!(hex::encode(other.verifying_key().as_bytes()));
    assert!(!fails(&b).is_empty());
    Ok(())
}

#[test]
fn findings_are_in_the_bundle_and_sealed() -> R {
    let d = recorded()?;
    let b = export(&d)?;
    assert_eq!(b["manifest"]["version"], 2);
    let findings = b["findings"].as_array().ok_or("findings")?;
    assert!(!findings.is_empty(), "the ssh reads are findings");
    let f = findings
        .iter()
        .find(|f| {
            f["rule_id"]
                .as_str()
                .is_some_and(|r| r.starts_with("secret-read"))
        })
        .ok_or("a secret-read finding")?;
    for k in [
        "event_id",
        "ts",
        "title",
        "severity",
        "controls",
        "explanation",
        "seal",
    ] {
        assert!(!f[k].is_null(), "{k}: {f}");
    }
    let r = helmlock_verify::verify(&b).map_err(|e| e.to_string())?;
    assert_eq!(r.findings, findings.len());
    assert_eq!(r.findings_sealed, findings.len(), "{r:?}");
    Ok(())
}

#[test]
fn tampered_findings_fail_even_when_resigned() -> R {
    let d = recorded()?;
    let good = export(&d)?;
    let fails = |b: &Value| helmlock_verify::verify(b).err().unwrap_or_default();

    // Edited without re-signing.
    let mut b = good.clone();
    b["findings"][0]["severity"] = json!("info");
    assert!(fails(&b).contains("changed after signing"), "{}", fails(&b));

    // Downgraded and re-signed: the seal in the chain no longer matches.
    resign(&d, &mut b)?;
    assert!(
        fails(&b).contains("don't match their seal"),
        "{}",
        fails(&b)
    );

    // Dropped and re-signed.
    let mut b = good.clone();
    b["findings"] = json!([]);
    resign(&d, &mut b)?;
    assert!(fails(&b).contains("were left out"), "{}", fails(&b));

    // Pointed at a seal that isn't the event's.
    let mut b = good.clone();
    b["findings"][0]["seal"] = json!("00".repeat(32));
    resign(&d, &mut b)?;
    assert!(
        fails(&b).contains("doesn't come from its seal"),
        "{}",
        fails(&b)
    );

    // An extra, unsealed finding on an event whose findings are sealed.
    let mut b = good.clone();
    let mut extra = b["findings"][0].clone();
    extra["seal"] = Value::Null;
    extra["rule_id"] = json!("made.up");
    if let Some(list) = b["findings"].as_array_mut() {
        list.push(extra);
    }
    resign(&d, &mut b)?;
    assert!(fails(&b).contains("isn't in its seal"), "{}", fails(&b));
    Ok(())
}

#[test]
fn expected_key_must_match() -> R {
    let d = recorded()?;
    let b = export(&d)?;
    let key = b["manifest"]["device_key"]
        .as_str()
        .ok_or("key")?
        .to_owned();
    let r = helmlock_verify::verify(&b).map_err(|e| e.to_string())?;
    assert!(!r.key_pinned);
    // The key id, the fingerprint and the public key all pin it.
    for expected in [r.key_id.clone(), r.fingerprint.clone(), key.to_uppercase()] {
        let pinned = helmlock_verify::verify_expecting(&b, Some(&expected))
            .map_err(|e| format!("{expected}: {e}"))?;
        assert!(pinned.key_pinned);
    }
    // Another key fails, though the bundle is otherwise valid.
    let other = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let other = hex::encode(other.verifying_key().as_bytes());
    let e = helmlock_verify::verify_expecting(&b, Some(&other))
        .err()
        .unwrap_or_default();
    assert!(e.contains("not the expected key"), "{e}");
    let e = helmlock_verify::verify_expecting(&b, Some("0123456789abcdef"))
        .err()
        .unwrap_or_default();
    assert!(e.contains("not the expected key"), "{e}");
    Ok(())
}

/// `helmlock verify` catches a decision or finding row edited in the
/// database, and a blocked action rewritten as allowed.
#[test]
fn store_verify_catches_edited_decisions_and_findings() -> R {
    let d = recorded()?;
    let store = Store::open_data_dir(&d.dir)?;
    let report = store.verify()?;
    assert_eq!(report.problem, None, "{report:?}");
    assert!(report.rows_sealed >= 3, "{report:?}");
    let problem = |store: &Store| -> R<String> {
        Ok(store
            .verify()?
            .problem
            .map(|p| p.to_string())
            .unwrap_or_default())
    };
    let tx = store.conn().unchecked_transaction()?;
    tx.execute(
        "UPDATE decisions SET decision = 'observe', enforced = 0 WHERE decision = 'block'",
        [],
    )?;
    let p = problem(&store)?;
    assert!(
        p.starts_with("decisions row") && p.contains("was modified"),
        "{p}"
    );
    tx.rollback()?;
    let tx = store.conn().unchecked_transaction()?;
    tx.execute("UPDATE risk_tags SET explanation = 'nothing to see'", [])?;
    let p = problem(&store)?;
    assert!(
        p.starts_with("findings row") && p.contains("was modified"),
        "{p}"
    );
    tx.rollback()?;
    let tx = store.conn().unchecked_transaction()?;
    tx.execute("DELETE FROM approvals", [])?;
    tx.execute("DELETE FROM decisions", [])?;
    assert!(problem(&store)?.contains("was deleted"));
    tx.rollback()?;
    assert_eq!(problem(&store)?, "");
    Ok(())
}

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/sample-bundle.json"
);

/// Regenerate the committed fixture (synthetic): `cargo test -p
/// helmlock-verify -- --ignored write_fixture`.
#[test]
#[ignore]
fn write_fixture() -> R {
    let d = recorded()?;
    let b = export(&d)?;
    std::fs::create_dir_all(std::path::Path::new(FIXTURE).parent().ok_or("dir")?)?;
    std::fs::write(FIXTURE, serde_json::to_string_pretty(&b)?)?;
    Ok(())
}

/// The fixture `verify.html` is tested against (web/src) verifies here too.
#[test]
fn the_committed_fixture_verifies() -> R {
    let b: Value = serde_json::from_str(&std::fs::read_to_string(FIXTURE)?)?;
    helmlock_verify::verify(&b).map_err(|e| e.to_string())?;
    Ok(())
}

/// A version 1 bundle (no findings section) still verifies.
#[test]
fn version_1_bundles_verify() -> R {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/sample-bundle-v1.json"
    );
    let b: Value = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    assert_eq!(b["manifest"]["version"], 1);
    assert!(b.get("findings").is_none());
    let r = helmlock_verify::verify(&b).map_err(|e| e.to_string())?;
    assert_eq!((r.version, r.findings), (1, 0));
    Ok(())
}

/// A bundle exported before the rename (format `glassbox-evidence`) still
/// verifies (docs/RENAMING.md); `verify.html` is checked against it too.
#[test]
fn bundles_from_before_the_rename_verify() -> R {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/legacy-glassbox-bundle.json"
    );
    let b: Value = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    assert_eq!(b["manifest"]["format"], "glassbox-evidence");
    helmlock_verify::verify(&b).map_err(|e| e.to_string())?;
    Ok(())
}

/// `verify.html`'s CSP pins its one script by hash.
#[test]
fn verify_html_csp_pins_its_script() -> R {
    use sha2::Digest;
    let html = include_str!("../verify.html");
    let start = html.find("<script>").ok_or("script")? + "<script>".len();
    let end = html.find("</script>").ok_or("script end")?;
    let digest = sha2::Sha256::digest(&html.as_bytes()[start..end]);
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for chunk in digest.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            b64.push(if i <= chunk.len() {
                T[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    assert!(
        html.contains(&format!("script-src 'sha256-{b64}'")),
        "regenerate the CSP hash"
    );
    assert!(
        !html.contains("http://") && !html.contains("https://"),
        "no network"
    );
    Ok(())
}
