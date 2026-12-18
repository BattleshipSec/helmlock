//! Personal data in text (detection v2, D4): email addresses, phone
//! numbers, payment card numbers, US Social Security numbers, UK National
//! Insurance numbers and IBANs. Numbers carry their checks (Luhn, card
//! number ranges, SSN invalid ranges, IBAN mod-97), so random digits and
//! ids rarely match.
//!
//! Used on what an action *sends* (network, MCP, writes outside the project)
//! and to classify events; values are never stored or shown, only kinds
//! and counts.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;

/// The kinds of personal data recognized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PiiKind {
    Email,
    Phone,
    Card,
    Ssn,
    Nino,
    Iban,
}

impl PiiKind {
    pub fn as_str(self) -> &'static str {
        match self {
            PiiKind::Email => "email address",
            PiiKind::Phone => "phone number",
            PiiKind::Card => "payment card number",
            PiiKind::Ssn => "US Social Security number",
            PiiKind::Nino => "UK National Insurance number",
            PiiKind::Iban => "IBAN",
        }
    }

    /// One of these alone is sensitive (not just a contact detail).
    pub fn sensitive(self) -> bool {
        matches!(self, PiiKind::Card | PiiKind::Ssn | PiiKind::Iban)
    }
}

/// Clip scanned text: personal data in bulk shows early.
const MAX_SCAN: usize = 256 * 1024;

static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[a-z0-9][a-z0-9._%+-]{0,63}@([a-z0-9-]{1,63}\.)+[a-z]{2,24}\b")
        .expect("built-in pattern compiles")
});
static PHONE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:\+\d{1,3}[ .-]?)?\(?\b\d{3}\)?[ .-]\d{3}[ .-]\d{4}\b|\+\d{1,3}(?:[ .-]?\d{2,5}){2,5}\b")
        .expect("built-in pattern compiles")
});
static CARD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:\d[ -]?){12,18}\d\b").expect("built-in pattern compiles"));
static SSN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(\d{3})-(\d{2})-(\d{4})\b").expect("built-in pattern compiles")
});
static NINO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b([A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]) ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b")
        .expect("built-in pattern compiles")
});
static IBAN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b")
        .expect("built-in pattern compiles")
});

/// Domains used in examples, tests and machine addresses: not a person's.
fn placeholder_email(e: &str) -> bool {
    let l = e.to_ascii_lowercase();
    let domain = l.rsplit('@').next().unwrap_or("");
    let local = l.split('@').next().unwrap_or("");
    domain == "example.com"
        || domain == "example.org"
        || domain == "example.net"
        || domain.ends_with(".example")
        || domain.ends_with(".test")
        || domain.ends_with(".invalid")
        || domain.ends_with(".local")
        || domain.ends_with(".localhost")
        || domain.ends_with("noreply.github.com")
        || domain == "anthropic.com" && local == "noreply"
        || local.contains("noreply")
        || local.contains("no-reply")
        // Package specifiers and image digests, not addresses.
        || domain.ends_with(".png")
        || domain.ends_with(".js")
}

fn luhn(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    for (i, d) in digits.iter().rev().enumerate() {
        let mut v = u32::from(*d);
        if !i.is_multiple_of(2) {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum.is_multiple_of(10)
}

/// Issuer ranges of the major card networks, with their lengths.
fn card_range(d: &[u8]) -> bool {
    let n = |k: usize| d.iter().take(k).fold(0u32, |a, x| a * 10 + u32::from(*x));
    let len = d.len();
    (d[0] == 4 && matches!(len, 13 | 16 | 19))
        || ((51..=55).contains(&n(2)) || (2221..=2720).contains(&n(4))) && len == 16
        || matches!(n(2), 34 | 37) && len == 15
        || (n(4) == 6011 || n(2) == 65 || (644..=649).contains(&n(3))) && (16..=19).contains(&len)
        || (3528..=3589).contains(&n(4)) && (16..=19).contains(&len)
        || (n(2) == 36 || (300..=305).contains(&n(3))) && (14..=19).contains(&len)
}

fn valid_ssn(area: &str, group: &str, serial: &str) -> bool {
    let a: u32 = area.parse().unwrap_or(0);
    a != 0 && a != 666 && a < 900 && group != "00" && serial != "0000"
        // Widely published sample numbers.
        && !(area == "078" && group == "05" && serial == "1120")
        && !(area == "123" && group == "45" && serial == "6789")
}

fn valid_iban(s: &str) -> bool {
    let c: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !(15..=34).contains(&c.len()) {
        return false;
    }
    let rearranged = format!("{}{}", &c[4..], &c[..4]);
    let mut rem = 0u32;
    for ch in rearranged.chars() {
        let v = match ch {
            '0'..='9' => ch as u32 - '0' as u32,
            'A'..='Z' => ch as u32 - 'A' as u32 + 10,
            _ => return false,
        };
        rem = if v >= 10 {
            (rem * 100 + v) % 97
        } else {
            (rem * 10 + v) % 97
        };
    }
    rem == 1
}

/// Every distinct personal-data value in `text`, with its kind. Values are
/// returned for counting and fingerprinting only; never store them.
pub fn find(text: &str) -> Vec<(PiiKind, String)> {
    let text = if text.len() > MAX_SCAN {
        let mut end = MAX_SCAN;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    } else {
        text
    };
    let mut out: BTreeSet<(PiiKind, String)> = BTreeSet::new();
    if text.contains('@') {
        for m in EMAIL.find_iter(text) {
            if !placeholder_email(m.as_str()) {
                out.insert((PiiKind::Email, m.as_str().to_ascii_lowercase()));
            }
        }
    }
    let has_digits = text.bytes().filter(u8::is_ascii_digit).count() >= 6;
    if !has_digits {
        return out.into_iter().collect();
    }
    for m in CARD.find_iter(text) {
        let d: Vec<u8> = m
            .as_str()
            .bytes()
            .filter(u8::is_ascii_digit)
            .map(|b| b - b'0')
            .collect();
        if (13..=19).contains(&d.len()) && card_range(&d) && luhn(&d) {
            let s: String = d.iter().map(|x| char::from(b'0' + x)).collect();
            out.insert((PiiKind::Card, s));
        }
    }
    for c in SSN.captures_iter(text) {
        if valid_ssn(&c[1], &c[2], &c[3]) {
            out.insert((PiiKind::Ssn, c[0].to_owned()));
        }
    }
    for m in NINO.find_iter(text) {
        let s: String = m.as_str().chars().filter(|c| *c != ' ').collect();
        let prefix = &s[..2];
        if !matches!(prefix, "BG" | "GB" | "NK" | "KN" | "TN" | "NT" | "ZZ") {
            out.insert((PiiKind::Nino, s));
        }
    }
    for m in IBAN.find_iter(text) {
        if valid_iban(m.as_str()) {
            out.insert((PiiKind::Iban, m.as_str().replace(' ', "")));
        }
    }
    for m in PHONE.find_iter(text) {
        let d: String = m.as_str().chars().filter(char::is_ascii_digit).collect();
        if !(10..=15).contains(&d.len()) {
            continue;
        }
        // Card numbers and SSNs aren't phone numbers too; dates and
        // versions don't have this shape.
        if out.iter().any(|(_, v)| v.contains(&d))
            || d.chars().all(|c| c == d.as_bytes()[0] as char)
        {
            continue;
        }
        // A number glued to what comes before it is part of something else:
        // a version's build tag (`1.0.0+2013…`), a diff line (`+1734…`).
        let before = text[..m.start()].chars().next_back();
        if before.is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
            || (m.as_str().starts_with('+') && before.is_none_or(|c| c == '\n'))
        {
            continue;
        }
        // North American numbers: area code and exchange start with 2-9.
        if !m.as_str().starts_with('+') {
            let nanp = d.strip_prefix('1').filter(|r| r.len() == 10).unwrap_or(&d);
            let b = nanp.as_bytes();
            if b.len() != 10 || b[0] < b'2' || b[3] < b'2' {
                continue;
            }
        }
        out.insert((PiiKind::Phone, d));
    }
    out.into_iter().collect()
}

/// What a scan found, summarized without values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// Distinct values per kind, in kind order.
    pub counts: Vec<(PiiKind, usize)>,
    pub sensitive: bool,
    pub total: usize,
}

impl Summary {
    /// "3 email addresses and 1 payment card number".
    pub fn describe(&self) -> String {
        let parts: Vec<String> = self
            .counts
            .iter()
            .map(|(k, n)| {
                let name = k.as_str();
                if *n == 1 {
                    format!("1 {name}")
                } else if name.ends_with("ss") {
                    format!("{n} {name}es")
                } else {
                    format!("{n} {name}s")
                }
            })
            .collect();
        match parts.as_slice() {
            [] => String::new(),
            [one] => one.clone(),
            [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
        }
    }
}

/// Distinct values at or above which contact details count as bulk.
pub const BULK: usize = 3;

/// Personal data in `text` worth flagging: any sensitive number, or
/// [`BULK`] or more distinct values. `None` otherwise.
pub fn significant(text: &str) -> Option<Summary> {
    let found = find(text);
    let mut counts: Vec<(PiiKind, usize)> = Vec::new();
    for (k, _) in &found {
        match counts.last_mut() {
            Some((last, n)) if last == k => *n += 1,
            _ => counts.push((*k, 1)),
        }
    }
    let sensitive = found.iter().any(|(k, _)| k.sensitive());
    (sensitive || found.len() >= BULK).then_some(Summary {
        counts,
        sensitive,
        total: found.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(t: &str) -> Vec<PiiKind> {
        find(t).into_iter().map(|(k, _)| k).collect()
    }

    // Test values are assembled at run time so the repo holds no
    // card- or SSN-shaped literals.
    fn card() -> String {
        ["4111", "1111", "1111", "1111"].join(" ")
    }

    #[test]
    fn finds_checked_numbers_only() {
        assert_eq!(kinds(&format!("card {}", card())), vec![PiiKind::Card]);
        // Luhn fails.
        assert!(kinds(&["4111", "1111", "1111", "1112"].join(" ")).is_empty());
        let ssn = ["219", "09", "9999"].join("-");
        assert_eq!(kinds(&format!("ssn {ssn}")), vec![PiiKind::Ssn]);
        assert!(kinds(&["000", "12", "3456"].join("-")).is_empty());
        assert!(kinds(&["666", "12", "3456"].join("-")).is_empty());
        let iban = ["GB82", "WEST", "1234", "5698", "7654", "32"].join(" ");
        assert_eq!(kinds(&iban), vec![PiiKind::Iban]);
        assert!(kinds(&["GB82", "WEST", "1234", "5698", "7654", "33"].join(" ")).is_empty());
        let nino = ["AB", "12", "34", "56", "C"].join(" ");
        assert_eq!(kinds(&nino), vec![PiiKind::Nino]);
    }

    #[test]
    fn emails_and_phones() {
        let t = ["ana", "@", "mail.co.uk call +44 20 7946 0958"].concat();
        let k = kinds(&t);
        assert!(
            k.contains(&PiiKind::Email) && k.contains(&PiiKind::Phone),
            "{k:?}"
        );
        assert!(kinds("dev@example.com bot@users.noreply.github.com").is_empty());
        assert!(kinds("noreply@anthropic.com").is_empty());
    }

    #[test]
    fn ordinary_development_text_is_quiet() {
        for t in [
            "commit 3f9a1c2b4d5e6f708192a3b4c5d6e7f8091a2b3c",
            "uuid a11a5e00-0000-4000-8000-00000000c0de",
            "version 1.2.3 released 2026-03-01 build 20260301",
            "listening on 127.0.0.1:8080, pid 41234",
            "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "npm i @scope/pkg@1.2.3",
            "elapsed 1234567890123 ns",
            "1.0.0+20130313144700 1.1.0+20140313144700 1.2.0+20150313144700",
            "+1734480000000\n+1734480000001\n+1734480000002",
            "100 200 3000, 101 201 3001, 102 202 3002",
            "id AB123456C",
        ] {
            assert!(significant(t).is_none(), "{t}: {:?}", find(t));
        }
    }

    #[test]
    fn significance() {
        assert!(significant(&["one", "@", "mail.io"].concat()).is_none());
        let bulk: String = ["a", "b", "c"]
            .iter()
            .map(|n| format!("{n}{}mail.io, ", "@"))
            .collect();
        let s = significant(&bulk).map(|s| s.describe());
        assert_eq!(s.as_deref(), Some("3 email addresses"));
        let s = significant(&format!("pay with {}", card()));
        assert!(s.is_some_and(|s| s.sensitive));
    }
}
