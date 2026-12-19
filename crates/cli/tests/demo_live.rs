//! `helmlock demo` plays one session live: the history is there at once,
//! then "Add Stripe checkout" arrives line by line and its critical finding
//! appears while the demo runs. Synthetic data only.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

type R<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// Kills the demo when the test ends, pass or fail.
struct Demo(Child);

impl Drop for Demo {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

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
    let start = body.find(['{', '[']).ok_or("no json")?;
    let end = body.rfind(['}', ']']).ok_or("no json")?;
    Ok(serde_json::from_str(&body[start..=end])?)
}

fn checkout(port: u16, cookie: &str) -> R<Option<serde_json::Value>> {
    let v = get_json(port, "/api/v1/sessions", cookie)?;
    Ok(v["sessions"]
        .as_array()
        .ok_or("no sessions")?
        .iter()
        .find(|s| s["title"] == "Add Stripe checkout")
        .cloned())
}

#[test]
fn the_demo_plays_a_session_live() -> R {
    let tmp = tempfile::tempdir()?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_helmlock"))
        // The demo keeps its data under the temp directory.
        .env("TMPDIR", tmp.path())
        .env("TEMP", tmp.path())
        .env("TMP", tmp.path())
        .env("HELMLOCK_LOG", "error")
        .args(["demo", "--no-open", "--port", "0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdout = child.stdout.take().ok_or("stdout")?;
    let _demo = Demo(child);
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(60);
    let url = loop {
        let line = rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))?;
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

    // At first: the history, but not the live session.
    let sessions = get_json(port, "/api/v1/sessions", &cookie)?;
    assert!(
        sessions["sessions"]
            .as_array()
            .is_some_and(|s| s.len() >= 4),
        "{sessions}"
    );
    assert!(checkout(port, &cookie)?.is_none(), "arrived too early");

    // Then it arrives, and its critical finding with it.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let found = get_json(
            port,
            "/api/v1/risks?rule=exfil.secret-after-injection",
            &cookie,
        )?;
        if found["items"].as_array().is_some_and(|i| !i.is_empty()) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the live session's finding never appeared"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(checkout(port, &cookie)?.is_some());
    Ok(())
}
