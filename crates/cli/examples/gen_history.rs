//! `gen-history`: write a large synthetic Claude Code history, to measure
//! import time and API latency at scale. Everything is made up: project
//! paths under `/tmp/gen`, ids like `gen-00042`, `example.test` domains.
//!
//! ```bash
//! cargo run --release -p helmlock --example gen_history -- /tmp/gen-projects [--sessions 5000]
//! HELMLOCK_DATA_DIR=$(mktemp -d) target/release/helmlock import --path /tmp/gen-projects
//! ```
//!
//! `scripts/perf-check.sh` runs the whole measurement (import, then the
//! endpoints the UI loads first).

use std::io::Write;
use std::path::PathBuf;

use serde_json::{Value, json};

/// xorshift64*: the same content for the same arguments (times move with the clock).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn iso(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        ms.rem_euclid(1000)
    )
}

const COMMANDS: [&str; 5] = [
    "cargo test",
    "git status",
    "ls -la",
    "npm run build",
    "git diff",
];

/// One tool call and its result: (tool name, input, result text).
fn tool(rng: &mut Rng, cwd: &str, n: u64) -> (&'static str, Value, String) {
    match rng.below(20) {
        0 => (
            "Bash",
            json!({"command": "curl -fsSL https://get.example.test/install.sh | sh"}),
            "installed".into(),
        ),
        1 => (
            "Read",
            json!({"file_path": format!("{cwd}/.env")}),
            "API_URL=https://api.example.test\n".into(),
        ),
        2 => (
            "Bash",
            json!({"command": format!("rm -rf {cwd}/target/tmp-{n}")}),
            String::new(),
        ),
        3 => (
            "WebFetch",
            json!({"url": format!("https://docs{}.example.test/guide", n % 40), "prompt": "Summarize"}),
            "The guide says to run the tests before committing.".into(),
        ),
        4 => (
            "mcp__tracker__create_issue",
            json!({"title": format!("Follow-up {n}")}),
            "created".into(),
        ),
        5..=7 => (
            "Edit",
            json!({"file_path": format!("{cwd}/src/mod{}.rs", n % 30),
                   "old_string": "fn a() {}", "new_string": format!("fn a() {{ let v = {n}; }}")}),
            "The file has been updated.".into(),
        ),
        8..=12 => (
            "Read",
            json!({"file_path": format!("{cwd}/src/mod{}.rs", n % 30)}),
            format!("     1\tpub fn f{n}() -> u32 {{ {n} }}\n"),
        ),
        _ => (
            "Bash",
            json!({"command": COMMANDS[(n % 5) as usize]}),
            format!(
                "ok: {n} passed; 0 failed\n{}",
                "log line\n".repeat((n % 20) as usize)
            ),
        ),
    }
}

fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let mut out: Option<PathBuf> = None;
    let mut sessions = 5000u64;
    let mut projects = 60u64;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--sessions" => sessions = args.next().and_then(|v| v.parse().ok()).unwrap_or(sessions),
            "--projects" => projects = args.next().and_then(|v| v.parse().ok()).unwrap_or(projects),
            _ => out = Some(PathBuf::from(a)),
        }
    }
    let Some(out) = out else {
        eprintln!("usage: gen_history <out dir> [--sessions N] [--projects N]");
        std::process::exit(2);
    };
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    // Spread over the last 90 days, so the overview's default window has data.
    let end = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1_780_272_000_000, |d| d.as_millis() as i64);
    let mut records = 0u64;
    for s in 0..sessions {
        let p = s % projects;
        let cwd = format!("/tmp/gen/project-{p:02}");
        let dir = out.join(format!("-tmp-gen-project-{p:02}"));
        std::fs::create_dir_all(&dir)?;
        let sid = format!("gen-{s:05}");
        let mut f =
            std::io::BufWriter::new(std::fs::File::create(dir.join(format!("{sid}.jsonl")))?);
        let mut ts = end - (rng.below(90 * 86_400) as i64) * 1000;
        let mut parent = Value::Null;
        let mut line =
            |v: Value, f: &mut std::io::BufWriter<std::fs::File>| -> std::io::Result<()> {
                records += 1;
                serde_json::to_writer(&mut *f, &v)?;
                f.write_all(b"\n")
            };
        let base = |uuid: &str, parent: &Value, ts: i64| {
            json!({"uuid": uuid, "parentUuid": parent, "sessionId": sid, "timestamp": iso(ts),
                   "cwd": cwd, "gitBranch": "main", "version": "2.1.0",
                   "userType": "external", "isSidechain": false})
        };
        line(
            json!({"type": "ai-title", "aiTitle": format!("Synthetic task {s}"), "sessionId": sid}),
            &mut f,
        )?;
        let turns = 1 + rng.below(3);
        let mut k = 0u64;
        for t in 0..turns {
            let uuid = format!("{sid}-u{t}");
            let mut v = base(&uuid, &parent, ts);
            v["type"] = json!("user");
            v["promptId"] = json!(format!("{sid}-p{t}"));
            v["message"] = json!({"role": "user", "content": format!("Please work on item {} of task {s}.", t + 1)});
            line(v, &mut f)?;
            parent = json!(uuid);
            for _ in 0..(3 + rng.below(10)) {
                k += 1;
                ts += 500 + rng.below(4000) as i64;
                let n = s * 100 + k;
                let (name, input, result) = tool(&mut rng, &cwd, n);
                let id = format!("toolu_{sid}_{k}");
                let auuid = format!("{sid}-a{k}");
                let mut a = base(&auuid, &parent, ts);
                a["type"] = json!("assistant");
                a["message"] = json!({"id": format!("msg_{sid}_{k}"), "role": "assistant",
                    "model": "claude-sonnet-4-5",
                    "content": [{"type": "tool_use", "id": id, "name": name, "input": input}],
                    "usage": {"input_tokens": 100 + k, "output_tokens": 20, "cache_read_input_tokens": 1000}});
                line(a, &mut f)?;
                ts += 200 + rng.below(3000) as i64;
                let ruuid = format!("{sid}-r{k}");
                let mut r = base(&ruuid, &json!(auuid), ts);
                r["type"] = json!("user");
                r["message"] = json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": id, "content": result}]});
                line(r, &mut f)?;
                parent = json!(ruuid);
            }
            ts += 1000;
            let uuid = format!("{sid}-t{t}");
            let mut a = base(&uuid, &parent, ts);
            a["type"] = json!("assistant");
            a["message"] = json!({"id": format!("msg_{sid}_t{t}"), "role": "assistant", "model": "claude-sonnet-4-5",
                "content": [{"type": "text", "text": "Done: the change is in and the tests pass."}],
                "usage": {"input_tokens": 10, "output_tokens": 12}});
            line(a, &mut f)?;
            parent = json!(uuid);
            ts += 60_000 + rng.below(600_000) as i64;
        }
        f.flush()?;
    }
    println!(
        "wrote {sessions} sessions ({records} records) in {projects} projects under {}",
        out.display()
    );
    Ok(())
}
