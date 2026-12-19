//! `helmlock-verify [--expect-key <key>] <bundle.json>`: check a helmlock
//! evidence bundle offline. Exit code 0 when it verifies, 1 when it doesn't,
//! 2 on bad usage.

use std::process::ExitCode;

const USAGE: &str = "usage: helmlock-verify [--expect-key <key id | fingerprint | public key | file>] <evidence.json>";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (expect, path) = match args.as_slice() {
        [path] if !path.starts_with('-') => (None, path),
        [flag, key, path] | [path, flag, key] if flag == "--expect-key" => (Some(key), path),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    // `--expect-key` takes the key itself or a file holding it.
    let expect = match expect {
        Some(k) if std::path::Path::new(k).is_file() => match std::fs::read_to_string(k) {
            Ok(t) => Some(t.trim().to_owned()),
            Err(e) => {
                eprintln!("can't read {k}: {e}");
                return ExitCode::from(2);
            }
        },
        Some(k) => Some(k.trim().to_owned()),
        None => None,
    };
    if expect
        .as_deref()
        .is_some_and(|k| !matches!(k.len(), 16 | 64) || !k.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        eprintln!(
            "--expect-key needs a key id (16 hex digits), a fingerprint or public key (64 hex digits), or a file holding one"
        );
        return ExitCode::from(2);
    }
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("can't read {path}: {e}");
            return ExitCode::from(2);
        }
    };
    let bundle: serde_json::Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{path} isn't JSON: {e}");
            return ExitCode::FAILURE;
        }
    };
    match helmlock_verify::verify_expecting(&bundle, expect.as_deref()) {
        Ok(r) => {
            println!(
                "VERIFIED: ledger records {}..{} ({} records), {} checkpoints, {} receipts ({} signed), {} events, {} findings ({} matched to their seal).",
                r.first_seq,
                r.last_seq,
                r.records,
                r.checkpoints,
                r.receipts,
                r.signed_receipts,
                r.events,
                r.findings,
                r.findings_sealed
            );
            if r.key_pinned {
                println!(
                    "Signed by the expected key {} (fingerprint {}).",
                    r.key_id, r.fingerprint
                );
            } else {
                println!(
                    "Note: this bundle is self-attested: it was checked against the key it carries, which anyone can generate."
                );
                println!(
                    "Signed by device key {} (fingerprint {}). Compare it with the key you expect, or rerun with --expect-key.",
                    r.key_id, r.fingerprint
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!("NOT VERIFIED: {e}");
            ExitCode::FAILURE
        }
    }
}
