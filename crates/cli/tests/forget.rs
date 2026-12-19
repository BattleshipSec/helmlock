//! `helmlock forget`, `helmlock retention` and the storage line of
//! `helmlock doctor`, run as the real binary against synthetic fixtures.

use std::path::Path;
use std::process::{Command, Output};

type R = Result<(), Box<dyn std::error::Error>>;

fn fixtures() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ingest/tests/fixtures/projects")
}

fn helmlock(data: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_helmlock"));
    let none = data.join("absent");
    c.env("HELMLOCK_DATA_DIR", data)
        .env("HELMLOCK_LOG", "error")
        .env("HELMLOCK_CLAUDE_DIR", none.join("claude"))
        .env("CODEX_HOME", none.join("codex"))
        .env("GEMINI_CLI_HOME", none.join("gemini"))
        .env("CURSOR_CONFIG_DIR", none.join("cursor"))
        .env("COPILOT_HOME", none.join("copilot"))
        .env("HELMLOCK_CURSOR_USER_DIR", none.join("cursor-user"))
        .stdin(std::process::Stdio::null());
    c
}

fn run(data: &Path, args: &[&str]) -> Result<(Output, String), Box<dyn std::error::Error>> {
    let out = helmlock(data).args(args).output()?;
    let stdout = String::from_utf8(out.stdout.clone())?;
    Ok((out, stdout))
}

fn imported() -> Result<(tempfile::TempDir, std::path::PathBuf), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let data = tmp.path().join("data");
    let out = helmlock(&data)
        .arg("import")
        .arg("--path")
        .arg(fixtures())
        .output()?;
    assert!(out.status.success());
    Ok((tmp, data))
}

#[test]
fn forget_a_session_needs_confirmation_and_keeps_verify_passing() -> R {
    let (_tmp, data) = imported()?;
    // No terminal, no --yes: refused, nothing deleted.
    let (out, _) = run(&data, &["forget", "--session", "sess-normal"])?;
    assert_eq!(out.status.code(), Some(2));
    // Unknown session.
    let (out, _) = run(&data, &["forget", "--session", "nope", "--yes"])?;
    assert_eq!(out.status.code(), Some(1));
    // Neither or both selectors: a usage error.
    assert!(!run(&data, &["forget", "--yes"])?.0.status.success());

    let (out, stdout) = run(&data, &["forget", "--session", "sess-normal", "--yes"])?;
    assert!(out.status.success(), "{stdout}");
    assert!(stdout.contains("Deleted 1 session"), "{stdout}");
    let (out, stdout) = run(&data, &["search", "session:sess-normal"])?;
    assert!(!out.status.success(), "{stdout}");

    let (out, stdout) = run(&data, &["verify"])?;
    assert!(out.status.success(), "{stdout}");
    assert!(stdout.contains("1 signed deletion records"), "{stdout}");
    assert!(stdout.contains("OK: the ledger is intact."), "{stdout}");
    Ok(())
}

#[test]
fn forget_a_project() -> R {
    let (_tmp, data) = imported()?;
    let (out, stdout) = run(&data, &["forget", "--project", "/tmp/elsewhere", "--yes"])?;
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    let (out, stdout) = run(&data, &["forget", "--project", "/tmp/demo", "--yes"])?;
    assert!(out.status.success(), "{stdout}");
    assert!(stdout.contains("Deleted 4 sessions"), "{stdout}");
    let (out, stdout) = run(&data, &["verify"])?;
    assert!(out.status.success(), "{stdout}");
    Ok(())
}

#[test]
fn retention_setting_and_storage_in_doctor() -> R {
    let (_tmp, data) = imported()?;
    let (_, stdout) = run(&data, &["retention"])?;
    assert!(stdout.contains("No retention set"), "{stdout}");
    let (out, _) = run(&data, &["retention", "--days", "0"])?;
    assert_eq!(out.status.code(), Some(2));
    // The fixtures are older than a day: setting it applies it.
    let (out, stdout) = run(&data, &["retention", "--days", "1"])?;
    assert!(out.status.success(), "{stdout}");
    assert!(stdout.contains("kept for 1 days"), "{stdout}");
    assert!(stdout.contains("Deleted 4 sessions"), "{stdout}");
    let config = std::fs::read_to_string(data.join("config.toml"))?;
    assert!(config.contains("[retention]\nkeep_days = 1"), "{config}");
    let (_, stdout) = run(&data, &["doctor"])?;
    assert!(stdout.contains("Storage: "), "{stdout}");
    assert!(stdout.contains("kept for 1 days"), "{stdout}");
    let (out, stdout) = run(&data, &["verify"])?;
    assert!(out.status.success(), "{stdout}");
    let (_, stdout) = run(&data, &["retention", "--off"])?;
    assert!(stdout.contains("Retention off"), "{stdout}");
    let (_, stdout) = run(&data, &["doctor"])?;
    assert!(stdout.contains("kept until you delete them"), "{stdout}");
    Ok(())
}
