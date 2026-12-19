//! First run of `helmlock up` with a lot of history: the UI answers (and the
//! sign-in link is printed) before past sessions finish importing, newest
//! sessions arrive first, and `/api/v1/import-status` reports progress.
//! Synthetic transcripts only.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};

type R<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SESSIONS: usize = 40;

fn helmlock(data: &Path, claude: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_helmlock"));
    let none = data.join("absent");
    c.env("HELMLOCK_DATA_DIR", data)
        .env("HELMLOCK_LOG", "error")
        .env("HELMLOCK_CLAUDE_DIR", claude)
        .env("CODEX_HOME", none.join("codex"))
        .env("GEMINI_CLI_HOME", none.join("gemini"))
        .env("CURSOR_CONFIG_DIR", none.join("cursor"))
        .env("COPILOT_HOME", none.join("copilot"))
        .env("HELMLOCK_CURSOR_USER_DIR", none.join("cursor-user"));
    c
}

/// `SESSIONS` small transcripts; `sess-000` is the oldest, the last the newest.
fn write_history(claude: &Path) -> R {
    let project = claude.join("projects").join("-tmp-demo");
    std::fs::create_dir_all(&project)?;
    let now = SystemTime::now();
    for i in 0..SESSIONS {
        let sid = format!("sess-{i:03}");
        let mut body = String::new();
        for n in 0..3 {
            body.push_str(
                &serde_json::json!({
                    "type": "user", "uuid": format!("{sid}-u{n}"), "sessionId": sid,
                    "timestamp": format!("2026-01-{:02}T09:00:0{n}Z", 1 + i % 28),
                    "cwd": "/tmp/demo",
                    "message": {"role": "user", "content": format!("synthetic prompt {n}")}
                })
                .to_string(),
            );
            body.push('\n');
        }
        let path = project.join(format!("{sid}.jsonl"));
        std::fs::write(&path, body)?;
        let age = Duration::from_secs(3600 * (SESSIONS - i) as u64);
        std::fs::File::options()
            .write(true)
            .open(&path)?
            .set_modified(now - age)?;
    }
    Ok(())
}

/// Kills `helmlock up` when the test ends, pass or fail.
struct Up(Child);

impl Drop for Up {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A minimal HTTP/1.1 GET; returns the status line, headers and body.
fn get(port: u16, path: &str, cookie: Option<&str>) -> R<(String, String)> {
    let mut s = TcpStream::connect(("127.0.0.1", port))?;
    s.set_read_timeout(Some(Duration::from_secs(20)))?;
    let cookie = cookie
        .map(|c| format!("Cookie: {c}\r\n"))
        .unwrap_or_default();
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{cookie}Connection: close\r\n\r\n"
    )?;
    let mut resp = String::new();
    s.read_to_string(&mut resp)?;
    let (head, body) = resp.split_once("\r\n\r\n").ok_or("no header end")?;
    Ok((head.to_owned(), body.to_owned()))
}

fn get_json(port: u16, path: &str, cookie: &str) -> R<serde_json::Value> {
    let (head, body) = get(port, path, Some(cookie))?;
    assert!(head.starts_with("HTTP/1.1 200"), "{path}: {head}");
    // Bodies may be chunked; the JSON is the part between the braces.
    let start = body.find(['{', '[']).ok_or("no json")?;
    let end = body.rfind(['}', ']']).ok_or("no json")?;
    Ok(serde_json::from_str(&body[start..=end])?)
}

fn session_ids(port: u16, cookie: &str) -> R<Vec<String>> {
    let v = get_json(port, "/api/v1/sessions?limit=1000", cookie)?;
    Ok(v["sessions"]
        .as_array()
        .ok_or("no sessions")?
        .iter()
        .filter_map(|s| s["id"].as_str().map(str::to_owned))
        .collect())
}

#[test]
fn ui_answers_before_history_import_ends_newest_first() -> R {
    let tmp = tempfile::tempdir()?;
    let data = tmp.path().join("data");
    let claude = tmp.path().join("claude");
    write_history(&claude)?;

    let mut child = helmlock(&data, &claude)
        .args(["up", "--no-open", "--no-otlp", "--import-delay-ms", "250"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdout = child.stdout.take().ok_or("stdout")?;
    let _up = Up(child);
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });

    // The sign-in link comes first, before the import finishes.
    let deadline = Instant::now() + Duration::from_secs(60);
    let url = loop {
        let line = rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))?;
        assert!(
            !line.starts_with("Imported "),
            "the import finished before the link was printed"
        );
        if let Some(i) = line.find("http://127.0.0.1:")
            && line.contains("/auth?t=")
        {
            break line[i..].trim().to_owned();
        }
    };
    let rest = url.trim_start_matches("http://127.0.0.1:");
    let (port, path) = rest.split_once('/').ok_or("bad url")?;
    let port: u16 = port.parse()?;
    let (head, _) = get(port, &format!("/{path}"), None)?;
    let cookie = head
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .starts_with("set-cookie:")
                .then(|| l["set-cookie:".len()..].trim().to_owned())
        })
        .ok_or("no cookie")?;
    let cookie = cookie.split(';').next().ok_or("cookie")?.to_owned();

    // The server answers while the import runs, and reports progress.
    // The background import counts its files right after the server starts.
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        let s = get_json(port, "/api/v1/import-status", &cookie)?;
        if s["files_total"].as_u64().unwrap_or(0) > 0 || Instant::now() > deadline {
            break s;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status["running"], true, "{status}");
    assert_eq!(status["files_total"], SESSIONS as u64, "{status}");
    assert!(status["files_done"].as_u64().ok_or("done")? < SESSIONS as u64);
    assert!(status["started_at"].as_i64().ok_or("started_at")? > 0);

    // Newest first: once a few files are in, the newest sessions are there
    // and the oldest isn't yet.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let s = get_json(port, "/api/v1/import-status", &cookie)?;
        let done = s["files_done"].as_u64().ok_or("done")?;
        if done >= 3 {
            assert_eq!(s["running"], true, "{s}");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the import made no progress: {s}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let ids = session_ids(port, &cookie)?;
    let newest = format!("sess-{:03}", SESSIONS - 1);
    assert!(ids.contains(&newest), "{ids:?}");
    assert!(
        ids.contains(&format!("sess-{:03}", SESSIONS - 2)),
        "{ids:?}"
    );
    assert!(!ids.contains(&"sess-000".to_owned()), "{ids:?}");

    // Everything arrives, and the status says it's done.
    let deadline = Instant::now() + Duration::from_secs(120);
    let done = loop {
        let s = get_json(port, "/api/v1/import-status", &cookie)?;
        if s["running"] == false {
            break s;
        }
        assert!(Instant::now() < deadline, "the import never finished: {s}");
        std::thread::sleep(Duration::from_millis(200));
    };
    assert_eq!(done["files_done"], SESSIONS as u64, "{done}");
    assert!(done["finished_at"].as_i64().is_some(), "{done}");
    assert!(done["error"].is_null(), "{done}");
    assert_eq!(session_ids(port, &cookie)?.len(), SESSIONS);
    Ok(())
}
