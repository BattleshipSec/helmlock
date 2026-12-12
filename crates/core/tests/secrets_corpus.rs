//! The secret detector on its test cases (detection v2): every type in
//! `rules/secrets.toml` has cases, every positive is found and redacted as
//! its kind, no negative is found as that kind, and the benign corpus stays
//! (almost) clean. Run with `--nocapture` for the numbers in docs/secrets.md.
//!
//! Cases are templates expanded here from a fixed seed, so the repository
//! never holds anything secret-shaped.

use std::collections::BTreeSet;

use helmlock_core::redact::{find, redact, types};
use serde::Deserialize;

#[derive(Deserialize)]
struct Cases {
    case: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    kind: String,
    positive: Vec<String>,
    negative: Vec<String>,
}

#[derive(Deserialize)]
struct Benign {
    sample: Vec<Sample>,
}

#[derive(Deserialize)]
struct Sample {
    name: String,
    text: String,
}

/// A small deterministic generator (xorshift64*).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

fn class(name: &str) -> Option<&'static str> {
    Some(match name {
        "A" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "a" => "abcdefghijklmnopqrstuvwxyz",
        "9" => "0123456789",
        "Aa" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "Aa9" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "a9" => "abcdefghijklmnopqrstuvwxyz0123456789",
        "A9" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        "hex" => "0123456789abcdef",
        "HEX" => "0123456789ABCDEF",
        "b64" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
        "url" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-",
        "bech32" => "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L",
        _ => return None,
    })
}

/// Expand `{N:class}`, and `{_}` to nothing (it splits a prefix so the file
/// never holds a secret-shaped string, like `concat!` in Rust tests);
/// anything else in braces stays as written.
fn expand(template: &str, seed: u64) -> String {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut out = String::new();
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        if let Some(r) = after.strip_prefix("_}") {
            rest = r;
            continue;
        }
        let spec = after.find('}').map(|close| (&after[..close], close));
        let parsed = spec.and_then(|(s, close)| {
            let (n, c) = s.split_once(':')?;
            Some((n.parse::<usize>().ok()?, class(c)?, close))
        });
        match parsed {
            Some((n, chars, close)) => {
                let chars = chars.as_bytes();
                for _ in 0..n {
                    out.push(chars[(rng.next() % chars.len() as u64) as usize] as char);
                }
                rest = &after[close + 1..];
            }
            None => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

fn load<T: serde::de::DeserializeOwned>(file: &str) -> T {
    let path = format!("{}/tests/fixtures/{file}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    toml::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"))
}

#[test]
fn every_secret_type_is_found_by_its_positives_and_not_its_negatives() {
    // Patterns compile lazily (on first use); make sure they all do.
    let broken: Vec<&str> = types()
        .iter()
        .filter(|t| !t.compiles())
        .map(|t| t.kind.as_str())
        .collect();
    assert!(broken.is_empty(), "patterns that don't compile: {broken:?}");
    let cases: Cases = load("secrets_cases.toml");
    let kinds: BTreeSet<&str> = types().iter().map(|t| t.kind.as_str()).collect();
    let covered: BTreeSet<&str> = cases.case.iter().map(|c| c.kind.as_str()).collect();
    let missing: Vec<_> = kinds.difference(&covered).collect();
    assert!(
        missing.is_empty(),
        "secret types without cases: {missing:?}"
    );
    let unknown: Vec<_> = covered.difference(&kinds).collect();
    assert!(unknown.is_empty(), "cases for unknown kinds: {unknown:?}");

    let mut failures = Vec::new();
    for (i, c) in cases.case.iter().enumerate() {
        assert!(
            !c.positive.is_empty() && !c.negative.is_empty(),
            "{}: needs positive and negative cases",
            c.kind
        );
        for (j, t) in c.positive.iter().enumerate() {
            let text = expand(t, (i * 100 + j) as u64);
            let found: Vec<&str> = find(&text).iter().map(|(k, _)| *k).collect();
            if !found.contains(&c.kind.as_str()) {
                failures.push(format!(
                    "{} positive {j} not found (found {found:?}): {text}",
                    c.kind
                ));
            }
            if !redact(&text).contains(&format!("[REDACTED:{}]", c.kind)) {
                failures.push(format!(
                    "{} positive {j} not redacted as its kind: {text}",
                    c.kind
                ));
            }
        }
        for (j, t) in c.negative.iter().enumerate() {
            let text = expand(t, (i * 100 + 50 + j) as u64);
            if find(&text).iter().any(|(k, _)| *k == c.kind) {
                failures.push(format!("{} negative {j} found: {text}", c.kind));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    println!(
        "secret types: {} kinds, {} patterns, all cases pass",
        kinds.len(),
        types().len()
    );
}

/// Measured false-positive rate on ordinary development text; the bound is
/// documented in docs/secrets.md.
#[test]
fn the_benign_corpus_stays_clean() {
    let benign: Benign = load("secrets_benign.toml");
    let mut hits = Vec::new();
    for (i, s) in benign.sample.iter().enumerate() {
        let text = expand(&s.text, 10_000 + i as u64);
        let found = find(&text);
        if !found.is_empty() {
            let kinds: Vec<&str> = found.iter().map(|(k, _)| *k).collect();
            hits.push(format!("{}: {kinds:?}", s.name));
        }
    }
    let rate = hits.len() as f64 / benign.sample.len() as f64;
    println!(
        "benign corpus: {} samples, {} with a finding ({:.1}%)",
        benign.sample.len(),
        hits.len(),
        rate * 100.0
    );
    assert!(
        rate <= 0.025,
        "false positives on benign text:\n{}",
        hits.join("\n")
    );
}

/// The table of secret types in docs/secrets.md, generated from
/// `rules/secrets.toml` (one row per kind).
fn types_table() -> String {
    let mut rows: Vec<(String, String, String, Vec<String>)> = Vec::new();
    for t in types() {
        match rows.iter_mut().find(|r| r.0 == t.kind) {
            Some(r) => {
                for d in &t.domains {
                    if !r.3.contains(d) {
                        r.3.push(d.clone());
                    }
                }
            }
            None => rows.push((
                t.kind.clone(),
                t.title.clone(),
                t.service.clone(),
                t.domains.clone(),
            )),
        }
    }
    let mut out =
        String::from("| Kind | What | Issued by | Expected destinations |\n|---|---|---|---|\n");
    for (kind, title, service, domains) in rows {
        let dest = if domains.is_empty() {
            "none (\"unverified\")".to_owned()
        } else {
            domains.join(", ")
        };
        out.push_str(&format!("| `{kind}` | {title} | {service} | {dest} |\n"));
    }
    out
}

/// docs/secrets.md lists every type, generated from the data. Run with
/// `HELMLOCK_UPDATE_DOCS=1` to rewrite the table.
#[test]
fn the_secrets_doc_lists_every_type() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/secrets.md");
    let doc = std::fs::read_to_string(path).unwrap_or_default();
    let (begin, end) = ("<!-- secret-types:begin -->\n", "<!-- secret-types:end -->");
    let (Some(b), Some(e)) = (doc.find(begin), doc.find(end)) else {
        panic!("docs/secrets.md lacks the secret-types markers");
    };
    let current = &doc[b + begin.len()..e];
    let want = types_table();
    if current != want {
        if std::env::var("HELMLOCK_UPDATE_DOCS").as_deref() == Ok("1") {
            let new = format!("{}{want}{}", &doc[..b + begin.len()], &doc[e..]);
            std::fs::write(path, new).unwrap_or_else(|err| panic!("{path}: {err}"));
        } else {
            panic!("docs/secrets.md is out of date; rerun with HELMLOCK_UPDATE_DOCS=1");
        }
    }
}
