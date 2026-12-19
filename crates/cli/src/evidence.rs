//! `helmlock evidence export|verify` (Phase C, C9): signed evidence
//! bundles (`docs/evidence-format.md`), verifiable offline with
//! `helmlock-verify` or `verify.html`.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Subcommand;
use helmlock_store::evidence::Scope;

#[derive(Debug, Subcommand)]
pub enum EvidenceCmd {
    /// Export a signed bundle for one session or the last N days.
    Export {
        #[arg(long, conflicts_with = "days")]
        session: Option<String>,
        #[arg(long)]
        days: Option<u64>,
        /// Write here instead of standard output.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Check a bundle (the same check as `helmlock-verify`).
    Verify {
        path: PathBuf,
        /// Fail unless the bundle was signed by this key: its key id,
        /// fingerprint or public key (hex), or a file holding one.
        #[arg(long, value_name = "KEY")]
        expect_key: Option<String>,
    },
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

pub fn run(cmd: EvidenceCmd) -> anyhow::Result<ExitCode> {
    match cmd {
        EvidenceCmd::Export {
            session,
            days,
            output,
        } => {
            let now = now_ms();
            let scope = match (session, days) {
                (Some(s), _) => Scope::Session(s),
                (None, Some(d)) => Scope::Range {
                    from: now
                        .saturating_sub(i64::try_from(d).unwrap_or(0).saturating_mul(86_400_000)),
                    to: now,
                },
                (None, None) => anyhow::bail!("give --session ID or --days N"),
            };
            let mut store = crate::open_store()?;
            let bundle = store
                .evidence(&scope, now)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let text = serde_json::to_string_pretty(&bundle)?;
            match output {
                Some(p) => {
                    std::fs::write(&p, text)?;
                    eprintln!(
                        "Wrote {} ({} ledger records), signed by device key {}.",
                        p.display(),
                        bundle["manifest"]["counts"]["records"],
                        bundle["signature"]["key_id"].as_str().unwrap_or("")
                    );
                }
                None => println!("{text}"),
            }
            Ok(ExitCode::SUCCESS)
        }
        EvidenceCmd::Verify { path, expect_key } => {
            let bundle: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            let expect = match expect_key {
                Some(k) if std::path::Path::new(&k).is_file() => {
                    Some(std::fs::read_to_string(&k)?.trim().to_owned())
                }
                k => k,
            };
            // The same usage check as `helmlock-verify`: a malformed key is
            // a typo, not a bundle signed by someone else.
            if expect
                .as_deref()
                .is_some_and(|k| !helmlock_verify::expected_key_well_formed(k))
            {
                eprintln!(
                    "--expect-key needs a key id (16 hex digits), a fingerprint or public key (64 hex digits), or a file holding one"
                );
                return Ok(ExitCode::from(2));
            }
            match helmlock_verify::verify_expecting(&bundle, expect.as_deref()) {
                Ok(r) => {
                    println!(
                        "VERIFIED: ledger records {}..{} ({} records), {} checkpoints, {} receipts ({} signed), {} events, {} findings ({} matched to their seal). Device key {} (fingerprint {}).",
                        r.first_seq,
                        r.last_seq,
                        r.records,
                        r.checkpoints,
                        r.receipts,
                        r.signed_receipts,
                        r.events,
                        r.findings,
                        r.findings_sealed,
                        r.key_id,
                        r.fingerprint
                    );
                    if !r.key_pinned {
                        println!(
                            "Note: self-attested (checked against the key the bundle carries). Compare the key id with the one you expect, or pass --expect-key."
                        );
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    println!("NOT VERIFIED: {e}");
                    Ok(ExitCode::FAILURE)
                }
            }
        }
    }
}
