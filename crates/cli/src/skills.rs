//! `helmlock skills` (detection v2, D5): scan the agent extensions on this
//! machine and in a project (skills, slash commands, subagents, plugins,
//! rules, MCP configurations) for risky commands, remote fetches,
//! obfuscation and injection-like text, and say which files are new or
//! changed since the last scan. Read-only on the files, no network.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use helmlock_core::model::Severity;
use helmlock_core::skills::{self, Finding};
use helmlock_store::skills::FileStatus;
use serde::Serialize;

/// Files read per directory tree, and bytes per file.
const MAX_FILES: usize = 5_000;
const MAX_BYTES: u64 = 1 << 20;

#[derive(Serialize)]
struct Scanned {
    path: String,
    agent: &'static str,
    what: &'static str,
    status: FileStatus,
    findings: Vec<Finding>,
}

/// Directory depth followed; symlinks are followed (skills and plugins are
/// often linked in), and the limit stops a link loop.
const MAX_DEPTH: usize = 12;

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    walk_depth(dir, out, 0);
}

fn walk_depth(dir: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if depth > MAX_DEPTH {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        if out.len() >= MAX_FILES {
            return;
        }
        let p = e.path();
        // `metadata` follows symlinks (`DirEntry::file_type` doesn't).
        let Ok(ft) = std::fs::metadata(&p).map(|m| m.file_type()) else {
            continue;
        };
        if ft.is_dir() {
            let name = e.file_name();
            if name == "node_modules" || name == ".git" {
                continue;
            }
            walk_depth(&p, out, depth + 1);
        } else if ft.is_file() && skills::scannable(&p.to_string_lossy()) {
            out.push(p);
        }
    }
}

fn files(
    home: Option<&Path>,
    project: Option<&Path>,
) -> Vec<(PathBuf, &'static str, &'static str)> {
    let mut out = Vec::new();
    let mut add = |root: &Path,
                   dirs: &[(&str, &'static str, &'static str)],
                   single: &[(&str, &'static str, &'static str)]| {
        for (rel, agent, what) in dirs {
            let mut found = Vec::new();
            walk(&root.join(rel), &mut found);
            out.extend(found.into_iter().map(|p| (p, *agent, *what)));
        }
        for (rel, agent, what) in single {
            let p = root.join(rel);
            if p.is_file() {
                out.push((p, *agent, *what));
            }
        }
    };
    if let Some(h) = home {
        add(h, skills::HOME_LOCATIONS, skills::HOME_FILES);
    }
    if let Some(p) = project {
        add(p, skills::PROJECT_LOCATIONS, skills::PROJECT_FILES);
    }
    out.sort();
    out.dedup_by(|a, b| a.0 == b.0);
    out
}

fn severity_rank(s: Severity) -> i64 {
    match s {
        Severity::None => 0,
        Severity::Info => 1,
        Severity::Low => 2,
        Severity::Medium => 3,
        Severity::High => 4,
        Severity::Critical => 5,
    }
}

pub fn run(
    project: Option<PathBuf>,
    home: Option<PathBuf>,
    json: bool,
    all: bool,
) -> anyhow::Result<ExitCode> {
    let home = home.or_else(|| directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf()));
    let project = project.or_else(|| std::env::current_dir().ok());
    let dir = helmlock_store::DataDir::resolve()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let rules = helmlock_hooks::load_policy(dir.root(), now).rules;
    let store = crate::open_store()?;
    let mut scanned = Vec::new();
    for (path, agent, what) in files(home.as_deref(), project.as_deref()) {
        let too_big = std::fs::metadata(&path).map_or(true, |m| m.len() > MAX_BYTES);
        if too_big {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        let shown = path.to_string_lossy().into_owned();
        let findings = skills::scan(&rules, &shown, &text);
        let max = findings
            .iter()
            .map(|f| severity_rank(f.severity))
            .max()
            .unwrap_or(0);
        let status = store.record_skill_file(
            &shown,
            agent,
            what,
            &helmlock_core::ids::sha256_hex(&bytes),
            &serde_json::to_value(&findings)?,
            max,
            now,
        )?;
        scanned.push(Scanned {
            path: shown,
            agent,
            what,
            status,
            findings,
        });
    }
    let flagged = scanned
        .iter()
        .filter(|s| s.findings.iter().any(|f| f.severity >= Severity::Medium))
        .count();
    if json {
        println!("{}", serde_json::to_string_pretty(&scanned)?);
        return Ok(ExitCode::SUCCESS);
    }
    let new = scanned
        .iter()
        .filter(|s| s.status == FileStatus::New)
        .count();
    let changed = scanned
        .iter()
        .filter(|s| s.status == FileStatus::Changed)
        .count();
    // Low findings are counted on their own so none is invisible.
    let low = scanned
        .iter()
        .flat_map(|s| &s.findings)
        .filter(|f| f.severity == Severity::Low)
        .count();
    println!(
        "{} extension file(s) scanned: {flagged} flagged, {low} low, {new} new, {changed} changed since the last scan.",
        scanned.len()
    );
    if low > 0 && !all {
        println!("Low findings are hidden: run with --all to see them.");
    }
    for s in &scanned {
        let risky: Vec<&Finding> = s
            .findings
            .iter()
            .filter(|f| all || f.severity >= Severity::Medium)
            .collect();
        if risky.is_empty() && s.status == FileStatus::Unchanged {
            continue;
        }
        if risky.is_empty() && !all && s.status == FileStatus::New && scanned.len() > 50 {
            continue;
        }
        let tag = match s.status {
            FileStatus::New => " [new]",
            FileStatus::Changed => " [changed]",
            FileStatus::Unchanged => "",
        };
        println!("\n{} ({} {}){tag}", s.path, s.agent, s.what);
        for f in risky {
            let line = f.line.map(|l| format!(" line {l}:")).unwrap_or_default();
            println!(
                "  {:<8} {}{line} {}\n           {}",
                f.severity.as_str(),
                f.title,
                if f.check.starts_with("rule:") {
                    format!("({})", &f.check[5..])
                } else {
                    String::new()
                },
                f.excerpt
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}
