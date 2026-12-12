//! Measures the secret detector (detection v2): throughput on ordinary
//! development text, and per-call latency on 4 KiB chunks (what the hook's
//! session context scans per tool result), with and without the keyword
//! prefilter.
//!
//!   cargo run --release -p helmlock-core --example bench_secrets [-- --min-mbps N]
//!
//! With `--min-mbps`, exits non-zero if prefiltered throughput is below N
//! MB/s (the CI floor, deliberately loose: shared runners are noisy).

use std::time::Instant;

use helmlock_core::redact::{find, find_without_prefilter, types};

fn corpus() -> String {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/secrets_benign.toml"
    );
    let text = std::fs::read_to_string(path).unwrap_or_default();
    // Ordinary text, repeated to about 2 MB; the templates stay as written.
    let mut out = String::new();
    while out.len() < 2_000_000 {
        out.push_str(&text);
    }
    out
}

fn chunks(text: &str, size: usize) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    while start < text.len() {
        let mut end = (start + size).min(text.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        out.push(&text[start..end]);
        start = end;
    }
    out
}

fn p99(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.total_cmp(b));
    v[((v.len() as f64 * 0.99) as usize).min(v.len() - 1)]
}

fn main() {
    let min_mbps: Option<f64> = std::env::args()
        .skip_while(|a| a != "--min-mbps")
        .nth(1)
        .and_then(|v| v.parse().ok());
    let text = corpus();
    let parts = chunks(&text, 4096);
    let mb = text.len() as f64 / 1_000_000.0;

    // Warm up (compiles the patterns).
    let _ = find(parts[0]);
    let _ = find_without_prefilter(parts[0]);

    let mut lat = Vec::with_capacity(parts.len());
    let t = Instant::now();
    let mut n = 0;
    for p in &parts {
        let s = Instant::now();
        n += find(p).len();
        lat.push(s.elapsed().as_secs_f64() * 1000.0);
    }
    let with = t.elapsed().as_secs_f64();

    let mut lat_raw = Vec::with_capacity(parts.len());
    let t = Instant::now();
    let mut m = 0;
    for p in &parts {
        let s = Instant::now();
        m += find_without_prefilter(p);
        lat_raw.push(s.elapsed().as_secs_f64() * 1000.0);
    }
    let without = t.elapsed().as_secs_f64();

    println!("| | MB/s | p99 per 4 KiB chunk (ms) |");
    println!("|---|---|---|");
    println!(
        "| with the keyword prefilter | {:.1} | {:.3} |",
        mb / with,
        p99(lat)
    );
    println!(
        "| every pattern on every chunk | {:.1} | {:.3} |",
        mb / without,
        p99(lat_raw)
    );
    println!(
        "\n{} patterns, {:.1} MB in {} chunks; {n} findings ({m} raw matches before checks).",
        types().len(),
        mb,
        parts.len()
    );
    if let Some(min) = min_mbps
        && mb / with < min
    {
        eprintln!(
            "throughput {:.1} MB/s is under the {min} MB/s floor",
            mb / with
        );
        std::process::exit(1);
    }
}
