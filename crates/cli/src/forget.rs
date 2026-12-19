//! `helmlock forget` (delete a session or a project's sessions) and
//! `helmlock retention` (keep sessions for N days). See docs/privacy.md.

use std::io::{BufRead as _, IsTerminal as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use helmlock_core::product;
use helmlock_store::forget::{ForgetReport, Reason};
use helmlock_store::{DataDir, Store, retention};

use crate::doctor::mb;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn summary(r: &ForgetReport) -> String {
    format!(
        "Deleted {} session{} ({} events, the content of {} ledger records, {} of stored content).",
        r.sessions,
        if r.sessions == 1 { "" } else { "s" },
        r.events,
        r.records,
        mb(r.blob_bytes)
    )
}

/// Ask for `yes` on a terminal; refuse without one.
fn confirm(yes: bool, what: &str) -> anyhow::Result<Option<ExitCode>> {
    if yes {
        return Ok(None);
    }
    if !std::io::stdin().is_terminal() {
        eprintln!(
            "{}: refusing to delete without confirmation; pass --yes",
            product::NAME
        );
        return Ok(Some(ExitCode::from(2)));
    }
    print!("Delete {what}? Type `yes` to confirm: ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    if answer.trim() != "yes" {
        println!("Cancelled; nothing was deleted.");
        return Ok(Some(ExitCode::from(1)));
    }
    Ok(None)
}

pub fn forget_cmd(
    session: Option<String>,
    project: Option<PathBuf>,
    yes: bool,
) -> anyhow::Result<ExitCode> {
    let dir = DataDir::resolve()?;
    if !dir.db_path().exists() {
        println!("Nothing recorded yet.");
        return Ok(ExitCode::SUCCESS);
    }
    let mut store = Store::open_data_dir(&dir).context("opening the database")?;
    let (ids, what) = match (session, project) {
        (Some(id), None) => {
            if !store
                .conn()
                .prepare("SELECT 1 FROM sessions WHERE id = ?1")?
                .exists([&id])?
            {
                eprintln!(
                    "{}: no session {id:?}. Session ids are shown in the UI and by `{} search`.",
                    product::NAME,
                    product::NAME
                );
                return Ok(ExitCode::from(1));
            }
            (vec![id.clone()], format!("session {id}"))
        }
        (None, Some(p)) => {
            let text = p.to_string_lossy().into_owned();
            let ids = store.sessions_in_project(&text)?;
            if ids.is_empty() {
                eprintln!(
                    "{}: no sessions recorded in {text:?} (give the project directory as the agent saw it).",
                    product::NAME
                );
                return Ok(ExitCode::from(1));
            }
            let what = format!(
                "{} session{} recorded in {text}",
                ids.len(),
                if ids.len() == 1 { "" } else { "s" }
            );
            (ids, what)
        }
        _ => {
            eprintln!(
                "{}: give exactly one of --session ID or --project PATH",
                product::NAME
            );
            return Ok(ExitCode::from(2));
        }
    };
    println!(
        "This permanently deletes {what} from {}: events, findings, decisions, file touches and raw records.\n\
         The tamper-evident ledger keeps its hash-only records and a signed note of this deletion. \
         Your agent's own transcripts are not touched.",
        product::NAME
    );
    if let Some(code) = confirm(yes, &what)? {
        return Ok(code);
    }
    let r = store.forget_sessions(&ids, Reason::User, now_ms())?;
    println!("{}", summary(&r));
    Ok(ExitCode::SUCCESS)
}

pub fn retention_cmd(days: Option<u32>, off: bool) -> anyhow::Result<ExitCode> {
    let dir = DataDir::resolve()?;
    if off {
        retention::set_keep_days(&dir, None)?;
        println!("Retention off: sessions are kept until you delete them.");
        return Ok(ExitCode::SUCCESS);
    }
    let Some(days) = days else {
        match retention::keep_days(&dir)? {
            Some(d) => println!(
                "Sessions are kept for {d} days (`{}` deletes older ones at start and daily).",
                product::NAME
            ),
            None => println!(
                "No retention set: sessions are kept until you delete them. `{} retention --days 90` sets one.",
                product::NAME
            ),
        }
        return Ok(ExitCode::SUCCESS);
    };
    if days == 0 || days > retention::MAX_DAYS {
        eprintln!(
            "{}: --days must be 1 to {}",
            product::NAME,
            retention::MAX_DAYS
        );
        return Ok(ExitCode::from(2));
    }
    retention::set_keep_days(&dir, Some(days))?;
    println!("Sessions are now kept for {days} days.");
    if dir.db_path().exists() {
        let mut store = Store::open_data_dir(&dir).context("opening the database")?;
        if let Some(r) = retention::apply(&mut store, &dir, now_ms())? {
            if r.sessions > 0 {
                println!("{}", summary(&r));
            } else {
                println!("No sessions are older than that.");
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Retention while `up` runs: at start, then once a day.
pub struct Retention {
    last: Option<Instant>,
}

impl Retention {
    pub fn new() -> Self {
        Self { last: None }
    }

    /// Apply the setting if it is due. Never fails `up`: problems are
    /// printed and retried the next day.
    pub fn tick(&mut self, store: &mut Store, dir: &DataDir) {
        if self
            .last
            .is_some_and(|t| t.elapsed() < Duration::from_secs(24 * 60 * 60))
        {
            return;
        }
        self.last = Some(Instant::now());
        match retention::apply(store, dir, now_ms()) {
            Ok(Some(r)) if r.sessions > 0 => println!("Retention: {}", summary(&r)),
            Ok(_) => {}
            Err(e) => eprintln!("Retention not applied: {e}"),
        }
    }
}
