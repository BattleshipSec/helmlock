//! Secret detection and redaction (detection v2).
//!
//! Raw content stays only in blobs. Everything shown or indexed goes through
//! [`redact`] first (via `preview::make_preview`). Matches become
//! `[REDACTED:<kind>]`. Where a pattern has a harmless prefix (a header name,
//! a URL's user), the prefix is kept for context.
//!
//! The secret types are data: `crates/core/rules/secrets.toml`. One
//! Aho-Corasick pass over each pattern's lowercase keywords picks the
//! patterns worth running, so adding types costs little on text that
//! doesn't contain their keywords. Matches can be required to have a
//! minimum Shannon entropy, and placeholders are skipped for generic forms.
//!
//! Detection is pattern-based, so it can miss secrets in unknown formats and
//! can occasionally redact something harmless. Unknown formats are why raw
//! content never leaves the blob store.

use std::borrow::Cow;
use std::sync::LazyLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::{Captures, Regex};
use serde::Deserialize;

/// Bump when the patterns change, so stored previews get re-redacted.
pub const REDACTION_VERSION: u32 = 2;

pub(crate) const SECRETS_FILE: &str = include_str!("../rules/secrets.toml");

#[derive(Deserialize)]
struct SecretsFile {
    #[serde(rename = "secret")]
    secrets: Vec<SecretDef>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretDef {
    id: String,
    title: String,
    service: String,
    #[serde(default)]
    keywords: Vec<String>,
    regex: String,
    #[serde(default)]
    group: usize,
    #[serde(default)]
    entropy: Option<f64>,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    check: Option<String>,
    #[serde(default)]
    generic: bool,
    #[serde(default)]
    references: bool,
}

/// One secret pattern (several may share a kind).
pub struct SecretType {
    /// The kind: `[REDACTED:<kind>]`, and the name stored with sightings.
    pub kind: String,
    pub title: String,
    pub service: String,
    /// Hosts this secret is expected to be sent to.
    pub domains: Vec<String>,
    pub keywords: Vec<String>,
    /// The pattern source; compiled on first use (the hook is a short-lived
    /// process, and most texts never need most patterns).
    source: String,
    re: std::sync::OnceLock<Option<Regex>>,
    group: usize,
    entropy: Option<f64>,
    check_jwt: bool,
    generic: bool,
    /// Skip references and placeholders (`${VAR}`, `<your-key>`, `os.environ[…]`)
    /// and names about a secret rather than holding one.
    references: bool,
}

struct Engine {
    types: Vec<SecretType>,
    /// Keywords of every type, in one automaton (ASCII case-insensitive).
    keywords: Option<AhoCorasick>,
    /// For each keyword pattern, the type it belongs to.
    owner: Vec<usize>,
    /// Types without keywords: always run.
    always: Vec<usize>,
}

static ENGINE: LazyLock<Engine> = LazyLock::new(|| {
    let file: SecretsFile = match toml::from_str(SECRETS_FILE) {
        Ok(f) => f,
        Err(e) => {
            // The file is compiled in and covered by tests; never panic at runtime.
            debug_assert!(false, "rules/secrets.toml: {e}");
            SecretsFile {
                secrets: Vec::new(),
            }
        }
    };
    let mut types = Vec::new();
    for d in file.secrets {
        // ASCII word boundaries and word characters: secrets are ASCII, and the
        // Unicode versions keep the regex engine off its fast path.
        let ascii = d
            .regex
            .replace(r"\b", r"(?-u:\b)")
            .replace(r"\w", "[A-Za-z0-9_]");
        let re = std::sync::OnceLock::new();
        types.push(SecretType {
            kind: d.id,
            title: d.title,
            service: d.service,
            domains: d.domains,
            keywords: d.keywords.iter().map(|k| k.to_ascii_lowercase()).collect(),
            source: ascii,
            re,
            group: d.group,
            entropy: d.entropy,
            check_jwt: d.check.as_deref() == Some("jwt"),
            generic: d.generic,
            references: d.references || d.generic,
        });
    }
    let mut owner = Vec::new();
    let mut words = Vec::new();
    let mut always = Vec::new();
    for (i, t) in types.iter().enumerate() {
        if t.keywords.is_empty() {
            always.push(i);
        }
        for k in &t.keywords {
            words.push(k.clone());
            owner.push(i);
        }
    }
    let keywords = AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .match_kind(MatchKind::Standard)
        .build(&words)
        .ok();
    Engine {
        types,
        keywords,
        owner,
        always,
    }
});

impl SecretType {
    /// The compiled pattern (`None`: it doesn't compile, which a test rules out).
    fn regex(&self) -> Option<&Regex> {
        self.re
            .get_or_init(|| {
                let re = Regex::new(&self.source)
                    .ok()
                    .filter(|re| re.captures_len() > self.group);
                debug_assert!(re.is_some(), "bad secret pattern {}", self.kind);
                re
            })
            .as_ref()
    }

    /// Whether the pattern compiles (for tests).
    pub fn compiles(&self) -> bool {
        self.regex().is_some()
    }
}

/// Every secret pattern, in the order they're applied.
pub fn types() -> &'static [SecretType] {
    &ENGINE.types
}

/// Expected destinations per kind (kinds with no known hosts are absent).
pub fn destinations() -> std::collections::BTreeMap<String, Vec<String>> {
    let mut m: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for t in types().iter().filter(|t| !t.domains.is_empty()) {
        let e = m.entry(t.kind.clone()).or_default();
        for d in &t.domains {
            if !e.contains(d) {
                e.push(d.clone());
            }
        }
    }
    m
}

/// Which patterns could match `text`, in order.
fn candidates(text: &str) -> Vec<usize> {
    let e = &*ENGINE;
    let mut on = vec![false; e.types.len()];
    for &i in &e.always {
        on[i] = true;
    }
    if let Some(ac) = &e.keywords {
        for m in ac.find_overlapping_iter(text) {
            if let Some(&i) = e.owner.get(m.pattern().as_usize()) {
                on[i] = true;
            }
        }
    }
    on.iter()
        .enumerate()
        .filter_map(|(i, &x)| x.then_some(i))
        .collect()
}

/// Shannon entropy in bits per character.
pub fn entropy(s: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    let mut n = 0usize;
    for c in s.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
        n += 1;
    }
    if n == 0 {
        return 0.0;
    }
    let n = n as f64;
    counts
        .values()
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// References and placeholders: a value that points at a secret, or stands
/// in for one, isn't one.
fn is_reference(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    const WORDS: &[&str] = &[
        "example",
        "your",
        "xxxx",
        "changeme",
        "change_me",
        "placeholder",
        "dummy",
        "sample",
        "redacted",
        "replace",
        "insert",
        "todo",
        "fake",
        "test1234",
        "secret_here",
        "here",
        "process.env",
        "os.environ",
        "getenv",
        "config.",
        "settings.",
        "env.",
        "vault:",
    ];
    WORDS.iter().any(|w| l.contains(w))
        || v.starts_with('$')
        || v.contains("${")
        || v.contains("{{")
        || v.contains('<')
}

/// Generic assignments also need a value that looks like a key: a digit and
/// a letter, and not a path, version or host name.
fn is_placeholder(v: &str) -> bool {
    is_reference(v)
        // A generic value needs a digit and a letter: words and numbers aren't keys.
        || !v.chars().any(|c| c.is_ascii_digit())
        || !v.chars().any(|c| c.is_ascii_alphabetic())
        // Paths, versions, hostnames.
        || v.contains('/') && !v.contains('+')
        || v.split('.').count() > 3
}

/// Names that refer to a secret (or are about one) rather than holding it:
/// `secret_name`, `token_url`, `author`, `auth_type`, `password_file`, …
fn names_not_a_secret(whole: &str) -> bool {
    let key = whole
        .split([':', '='])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    const PARTS: &[&str] = &[
        "author",
        "name",
        "type",
        "file",
        "path",
        "url",
        "uri",
        "endpoint",
        "dir",
        "version",
        "header",
        "expir",
        "length",
        "count",
        "size",
        "_id",
        "ref",
        "prefix",
        "format",
        "field",
        "method",
        "mode",
        "scope",
        "provider",
        "policy",
        "hash",
        "digest",
        "checksum",
        "tokeniz",
        "max_token",
    ];
    PARTS.iter().any(|p| key.contains(p))
}

/// The header of a JWT decodes to JSON naming an algorithm.
fn jwt_header_ok(token: &str) -> bool {
    let header = token.split('.').next().unwrap_or("");
    let Some(bytes) = b64url_decode(header) else {
        return false;
    };
    serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .is_some_and(|v| v.get("alg").is_some())
}

fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// Whether a matched value passes the type's extra checks.
fn accept(t: &SecretType, value: &str, whole: &str) -> bool {
    if value.starts_with("[REDACTED:") {
        return false;
    }
    if t.entropy.is_some_and(|min| entropy(value) < min) {
        return false;
    }
    if t.generic && is_placeholder(value) {
        return false;
    }
    if t.references && is_reference(value) {
        return false;
    }
    if t.references && names_not_a_secret(whole) {
        return false;
    }
    if t.check_jwt && !jwt_header_ok(whole) {
        return false;
    }
    true
}

/// Replace every detected secret in `text` with `[REDACTED:<kind>]`.
pub fn redact(text: &str) -> Cow<'_, str> {
    let mut out: Cow<'_, str> = Cow::Borrowed(text);
    for i in candidates(text) {
        let t = &ENGINE.types[i];
        let Some(re) = t.regex() else { continue };
        if !re.is_match(&out) {
            continue;
        }
        let replaced = re
            .replace_all(&out, |c: &Captures<'_>| {
                let whole = c.get(0).map(|m| m.as_str()).unwrap_or("");
                let Some(secret) = c.get(t.group) else {
                    return whole.to_owned();
                };
                if !accept(t, secret.as_str(), whole) {
                    return whole.to_owned();
                }
                let start = secret.start() - c.get(0).map(|m| m.start()).unwrap_or(0);
                let end = start + secret.as_str().len();
                format!("{}[REDACTED:{}]{}", &whole[..start], t.kind, &whole[end..])
            })
            .into_owned();
        out = Cow::Owned(replaced);
    }
    out
}

/// Like [`find`], but runs every pattern without the keyword prefilter.
/// Only for measuring what the prefilter saves (`examples/bench_secrets.rs`).
#[doc(hidden)]
pub fn find_without_prefilter(text: &str) -> usize {
    ENGINE
        .types
        .iter()
        .filter_map(|t| t.regex())
        .map(|re| re.captures_iter(text).count())
        .sum()
}

/// Every detected secret in `text`, as `(kind, value)`, deduplicated. Uses
/// the same patterns as [`redact`]. Values shorter than 8 characters are
/// skipped (too generic to track).
pub fn find(text: &str) -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = Vec::new();
    for i in candidates(text) {
        let t: &'static SecretType = &ENGINE.types[i];
        let Some(re) = t.regex() else { continue };
        for c in re.captures_iter(text) {
            let Some(secret) = c.get(t.group) else {
                continue;
            };
            let v = secret.as_str();
            let whole = c.get(0).map(|m| m.as_str()).unwrap_or("");
            if v.chars().count() < 8 || !accept(t, v, whole) {
                continue;
            }
            // A value inside one an earlier pattern already claimed (a key
            // inside a private key block, a token inside a URL) is that one.
            if !out.iter().any(|(_, x)| x.contains(v)) {
                out.push((t.kind.as_str(), v.to_owned()));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fake secrets are assembled with concat! so no secret-shaped literal
    // appears in the source (the public-repo scanner would rightly flag it).

    fn red(s: &str) -> String {
        redact(s).into_owned()
    }

    #[test]
    fn redacts_known_token_formats() {
        let cases = [
            (concat!("key=AKIA", "ABCDEFGHIJKLMNOP"), "aws-access-key"),
            (
                concat!("ghp_", "abcdefghijklmnopqrstuvwxyz0123456789AB"),
                "github-token",
            ),
            (
                concat!("github_pat_", "11ABCDEFG0123456789_abcdefghijkl"),
                "github-token",
            ),
            (
                concat!("sk-ant-", "api03-abcdefghijklmnopqrstuvwxyz"),
                "anthropic-key",
            ),
            (
                concat!("sk-proj-", "abcdefghijklmnopqrstuvwxyz012345"),
                "openai-key",
            ),
            (concat!("xoxb-", "123456789012-abcdefghij"), "slack-token"),
            (
                concat!("AIza", "SyA1234567890abcdefghijklmnopqrstuv"),
                "google-api-key",
            ),
            (concat!("sk_live_", "abcdefghijklmnop1234"), "stripe-key"),
            (
                concat!(
                    "eyJhbGciOiJIUzI1NiJ9",
                    ".eyJzdWIiOiIxMjM0NTY3ODkwIn0",
                    ".SflKxwRJSMeKKF2QT4fwpM"
                ),
                "jwt",
            ),
        ];
        for (input, kind) in cases {
            let out = red(input);
            assert!(
                out.contains(&format!("[REDACTED:{kind}]")),
                "{input} -> {out}"
            );
        }
    }

    #[test]
    fn keeps_context_around_the_secret() {
        let header = concat!("Authorization: Bearer ", "abc123def456ghi789jkl");
        assert_eq!(
            red(header),
            "Authorization: Bearer [REDACTED:authorization]"
        );
        let url = concat!("postgres://app:", "hunter2pw", "@db.internal:5432/x");
        assert_eq!(
            red(url),
            "postgres://app:[REDACTED:url-password]@db.internal:5432/x"
        );
        let aws = concat!(
            "aws_secret_access_key = ",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        );
        assert_eq!(
            red(aws),
            "aws_secret_access_key = [REDACTED:aws-secret-key]"
        );
    }

    #[test]
    fn env_files_and_code_assignments() {
        let env = concat!(
            "DEBUG=1\nDB_PASS",
            "WORD=correct-horse\nexport API_KEY=",
            "abc\nTOKEN=$FROM_ENV\n"
        );
        let out = red(env);
        assert!(out.contains("DEBUG=1"));
        assert!(out.contains("DB_PASSWORD=[REDACTED:env-secret]"), "{out}");
        assert!(
            out.contains("export API_KEY=[REDACTED:env-secret]"),
            "{out}"
        );
        assert!(
            out.contains("TOKEN=$FROM_ENV"),
            "references are kept: {out}"
        );
        let code = concat!("let password = \"s3cret", "Value9\";");
        assert_eq!(red(code), "let password = \"[REDACTED:assigned-secret]\";");
    }

    #[test]
    fn private_key_blocks_even_when_truncated() {
        let block = concat!(
            "before\n-----BEGIN RSA PRIV",
            "ATE KEY-----\nMIIEow\nabc\n-----END RSA PRIV",
            "ATE KEY-----\nafter"
        );
        assert_eq!(red(block), "before\n[REDACTED:private-key]\nafter");
        let cut = concat!(
            "x -----BEGIN OPENSSH PRIV",
            "ATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA"
        );
        assert_eq!(red(cut), "x [REDACTED:private-key]");
    }

    #[test]
    fn leaves_ordinary_text_alone() {
        for s in [
            "token: String, password: &str",
            "let token = random_hex(32)?;",
            "sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            concat!("uuid 123e4567-e89b-", "12d3-a456-426614174000"),
            "https://example.com/path?q=1",
            "risk-critical and task-oriented skills",
            "Bearer short",
        ] {
            assert_eq!(red(s), s);
        }
    }

    #[test]
    fn idempotent() {
        let s = concat!(
            "TOKEN=",
            "abcdef123456 and ghp_",
            "abcdefghijklmnopqrstuvwxyz0123456789AB"
        );
        let once = red(s);
        assert_eq!(red(&once), once);
    }
}
