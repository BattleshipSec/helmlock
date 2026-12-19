//! Verify a helmlock evidence bundle (`docs/evidence-format.md`) without
//! helmlock: only SHA-256, Ed25519 and JSON. The canonical JSON code (RFC
//! 8785) is the same file helmlock itself uses.
//!
//! What a successful verification shows:
//! - the manifest was signed by the bundle's device key, and every section
//!   is exactly what the manifest committed to;
//! - the ledger records form one unbroken chain (nothing edited, removed
//!   or reordered), ending at a checkpoint signed by the same key;
//! - every receipt is the raw bytes of a record in that chain, and every
//!   signed receipt's signature is valid;
//! - (format 2) every finding is about an event in the chain, and the
//!   findings of each event match the seal the ledger chained for them
//!   (unless redaction changed their text).
//!
//! What it can't show: that the device key belongs to who you think it does
//! (unless the caller passes the key it expects, see [`verify_expecting`];
//! else compare its id out of band, or use the team server's anchored key), or
//! that a machine's owner didn't rewrite and re-sign everything before
//! exporting (see the threat model).

use std::collections::BTreeSet;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[path = "../../core/src/jcs.rs"]
mod jcs;

pub const FORMAT: &str = "helmlock-evidence";
/// Format identifiers of earlier names, still accepted: bundles exported
/// before the rename keep verifying (docs/RENAMING.md).
pub const LEGACY_FORMATS: &[&str] = &["glassbox-evidence"];

/// Bundle format versions this verifier understands. Version 1 has no
/// `findings` section.
pub const VERSIONS: &[u64] = &[1, 2];

/// What a valid bundle contains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub version: u64,
    pub key_id: String,
    /// The signing key's full fingerprint: SHA-256 of the 32-byte public
    /// key (hex). `key_id` is its first 16 digits.
    pub fingerprint: String,
    /// The signing key (hex).
    pub public_key: String,
    /// Whether the key was checked against one given by the caller
    /// (`--expect-key`). `false`: the bundle is self-attested.
    pub key_pinned: bool,
    pub first_seq: u64,
    pub last_seq: u64,
    pub records: usize,
    pub checkpoints: usize,
    pub receipts: usize,
    pub signed_receipts: usize,
    pub events: usize,
    pub findings: usize,
    /// Findings whose rows were recomputed and matched their seal record
    /// in the chain (the rest weren't sealed, or redaction changed their
    /// text; those are only shown to belong to an event in the chain).
    pub findings_sealed: usize,
    pub sessions: Vec<String>,
}

/// Is `expected` shaped like something `--expect-key` accepts: a key id
/// (16 hex digits), or a fingerprint or public key (64 hex digits)? Front
/// ends reject anything else as bad usage, so a typo isn't reported as a
/// signature by another key.
pub fn expected_key_well_formed(expected: &str) -> bool {
    let e = expected.trim();
    matches!(e.len(), 16 | 64) && e.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Does `expected` name `key`? It may be the key id (16 hex digits), the
/// full fingerprint (SHA-256 of the key, 64 hex digits) or the public key
/// itself (64 hex digits). Case and surrounding whitespace don't matter.
pub fn key_matches(key_hex: &str, expected: &str) -> bool {
    let e = expected.trim().to_ascii_lowercase();
    let Some(bytes) = unhex(key_hex) else {
        return false;
    };
    let fp = sha256(&bytes);
    !e.is_empty() && (e == key_hex.to_ascii_lowercase() || e == fp || e == fp[..16])
}

/// Rebuild the canonical JSON of a findings seal (`docs/evidence-format.md`)
/// from a bundle's findings of one event.
fn findings_seal(event_id: &str, group: &[&Value]) -> Result<String, String> {
    const SEVERITIES: [&str; 6] = ["none", "info", "low", "medium", "high", "critical"];
    let mut rows = Vec::new();
    for f in group {
        let severity = SEVERITIES
            .iter()
            .position(|s| f["severity"].as_str() == Some(s))
            .ok_or("a finding has an unknown severity")?;
        let controls = serde_json::to_string(&f["controls"]).map_err(|e| e.to_string())?;
        rows.push(serde_json::json!({
            "rule_id": f["rule_id"],
            "severity": severity,
            "title": f["title"],
            "explanation": f["explanation"],
            "owasp_id": f["owasp_id"],
            "heuristic": i64::from(f["heuristic"].as_bool().unwrap_or(false)),
            "controls": controls,
            "confidence": f["confidence"],
        }));
    }
    canon(&serde_json::json!({ "table": "findings", "key": event_id, "rows": rows }))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn canon(v: &Value) -> Result<String, String> {
    jcs::canonicalize(v).map_err(|e| format!("not canonicalizable: {e:?}"))
}

fn key_id(key: &VerifyingKey) -> String {
    sha256(key.as_bytes())[..16].to_owned()
}

fn verify_sig(key: &VerifyingKey, message: &str, sig_hex: &str) -> bool {
    let Some(bytes) = unhex(sig_hex) else {
        return false;
    };
    let Ok(arr) = <[u8; 64]>::try_from(bytes.as_slice()) else {
        return false;
    };
    key.verify(message.as_bytes(), &Signature::from_bytes(&arr))
        .is_ok()
}

fn s<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing `{k}`"))
}

/// Verify a parsed bundle against the key it carries (self-attested: see
/// [`verify_expecting`]).
pub fn verify(bundle: &Value) -> Result<Report, String> {
    verify_expecting(bundle, None)
}

/// Verify a parsed bundle. With `expected` (a key id, fingerprint or public
/// key, see [`key_matches`]), it fails unless the bundle was signed by that
/// key.
pub fn verify_expecting(bundle: &Value, expected_key: Option<&str>) -> Result<Report, String> {
    let manifest = bundle.get("manifest").ok_or("no manifest")?;
    let format = manifest.get("format").and_then(Value::as_str);
    if !format.is_some_and(|f| f == FORMAT || LEGACY_FORMATS.contains(&f)) {
        return Err("not a helmlock evidence bundle".into());
    }
    let version = manifest
        .get("version")
        .and_then(Value::as_u64)
        .filter(|v| VERSIONS.contains(v))
        .ok_or("unsupported bundle version")?;
    // 1. The manifest's signature, by the device key it names.
    let key_hex = s(manifest, "device_key")?;
    let key_bytes = unhex(key_hex).ok_or("bad device key")?;
    let key = <[u8; 32]>::try_from(key_bytes.as_slice())
        .ok()
        .and_then(|b| VerifyingKey::from_bytes(&b).ok())
        .ok_or("bad device key")?;
    if let Some(e) = expected_key
        && !key_matches(key_hex, e)
    {
        return Err(format!(
            "the bundle was signed by key {}, not the expected key",
            key_id(&key)
        ));
    }
    let sig = bundle.get("signature").ok_or("no signature")?;
    if s(sig, "key_id")? != key_id(&key) {
        return Err("the signature names a different key".into());
    }
    if !verify_sig(&key, &canon(manifest)?, s(sig, "ed25519")?) {
        return Err("the manifest's signature is invalid".into());
    }
    // 2. Every section is what the manifest committed to.
    let sections: &[&str] = if version >= 2 {
        &[
            "ledger",
            "checkpoints",
            "receipts",
            "policies",
            "events",
            "findings",
        ]
    } else {
        &["ledger", "checkpoints", "receipts", "policies", "events"]
    };
    for &name in sections {
        let section = bundle
            .get(name)
            .ok_or_else(|| format!("no `{name}` section"))?;
        let want = manifest["sections"][name]
            .as_str()
            .ok_or_else(|| format!("manifest lacks `{name}`"))?;
        if sha256(canon(section)?.as_bytes()) != want {
            return Err(format!("the `{name}` section was changed after signing"));
        }
    }
    // 3. The ledger: one unbroken chain.
    let chain = &manifest["chain"];
    let first_seq = chain["first_seq"]
        .as_u64()
        .ok_or("manifest lacks chain.first_seq")?;
    let last_seq = chain["last_seq"]
        .as_u64()
        .ok_or("manifest lacks chain.last_seq")?;
    let mut prev = s(chain, "first_prev_hash")?.to_owned();
    let mut expected = first_seq;
    let mut raws = BTreeSet::new();
    let mut events_in_chain = BTreeSet::new();
    let mut hash_at = std::collections::BTreeMap::new();
    let mut seals = std::collections::BTreeMap::new();
    let ledger = bundle["ledger"].as_array().ok_or("`ledger` isn't a list")?;
    for row in ledger {
        let seq = row["seq"].as_u64().ok_or("a record has no seq")?;
        if seq != expected {
            return Err(format!("record {expected} is missing (found {seq})"));
        }
        if s(row, "prev_hash")? != prev {
            return Err(format!("record {seq} doesn't link to the previous record"));
        }
        let record = s(row, "record")?;
        let parsed: Value =
            serde_json::from_str(record).map_err(|_| format!("record {seq} isn't JSON"))?;
        if canon(&parsed)? != record {
            return Err(format!("record {seq} isn't canonical"));
        }
        if parsed["seq"].as_u64() != Some(seq) {
            return Err(format!("record {seq} claims another sequence number"));
        }
        let hash = sha256(format!("{record}{prev}").as_bytes());
        if hash != s(row, "hash")? {
            return Err(format!("record {seq} was modified"));
        }
        if let Some(r) = parsed["raw"].as_str() {
            raws.insert(r.to_owned());
        }
        for e in parsed["events"].as_array().into_iter().flatten() {
            if let Some(e) = e.as_str() {
                events_in_chain.insert(e.to_owned());
            }
        }
        if parsed["source"]
            .as_str()
            .is_some_and(|s| s == "seal" || s == "seal.backfill")
            && let (Some(origin), Some(raw)) = (parsed["origin"].as_str(), parsed["raw"].as_str())
            && let Some(event) = origin.strip_prefix("findings/")
        {
            // The latest seal of each event's findings in the run.
            seals.insert(event.to_owned(), raw.to_owned());
        }
        hash_at.insert(seq, hash.clone());
        prev = hash;
        expected += 1;
    }
    if expected != last_seq + 1 {
        return Err(format!(
            "the chain ends at {} but the manifest says {last_seq}",
            expected - 1
        ));
    }
    // 4. Signed checkpoints, one of them at the end of the chain.
    let checkpoints = bundle["checkpoints"]
        .as_array()
        .ok_or("`checkpoints` isn't a list")?;
    let mut covered = false;
    for cp in checkpoints {
        let signed = serde_json::json!({
            "v": cp["v"], "chain_id": cp["chain_id"], "seq": cp["seq"], "head_hash": cp["head_hash"],
            "count": cp["count"], "time": cp["time"], "key_id": cp["key_id"],
        });
        if s(cp, "key_id")? != key_id(&key) || !verify_sig(&key, &canon(&signed)?, s(cp, "sig")?) {
            return Err("a checkpoint's signature is invalid".into());
        }
        let seq = cp["seq"].as_u64().ok_or("a checkpoint has no seq")?;
        if let Some(h) = hash_at.get(&seq) {
            if Some(h.as_str()) != cp["head_hash"].as_str() {
                return Err(format!("checkpoint {seq} doesn't match the chain"));
            }
            covered |= seq == last_seq;
        }
    }
    if !covered {
        return Err("no signed checkpoint covers the end of the chain".into());
    }
    // 5. Receipts: raw records of this chain; signed ones verify.
    let receipts = bundle["receipts"]
        .as_array()
        .ok_or("`receipts` isn't a list")?;
    let mut signed_receipts = 0;
    for r in receipts {
        let line = r.as_str().ok_or("a receipt isn't a string")?;
        if !raws.contains(&sha256(line.as_bytes())) {
            return Err("a receipt isn't part of the chain".into());
        }
        let mut v: Value = serde_json::from_str(line).map_err(|_| "a receipt isn't JSON")?;
        if let Some(sig) = v.get("sig").cloned()
            && sig.is_object()
        {
            if let Value::Object(m) = &mut v {
                m.remove("sig");
                m.remove("v");
            }
            if s(&sig, "key_id")? != key_id(&key)
                || !verify_sig(&key, &canon(&v)?, s(&sig, "ed25519")?)
            {
                return Err("a receipt's signature is invalid".into());
            }
            signed_receipts += 1;
        }
    }
    // 6. Context events must come from records in the chain.
    let events = bundle["events"].as_array().ok_or("`events` isn't a list")?;
    for e in events {
        if !events_in_chain.contains(s(e, "id")?) {
            return Err("an event isn't from a record in the chain".into());
        }
    }
    // 7. Findings (version 2): each is about an event in the chain; a
    //    finding naming a seal comes from that event's latest seal in the
    //    run, and unless redaction changed its text, the event's findings
    //    hash to exactly that seal.
    let empty = Vec::new();
    let findings = if version >= 2 {
        bundle["findings"]
            .as_array()
            .ok_or("`findings` isn't a list")?
    } else {
        &empty
    };
    let mut groups: std::collections::BTreeMap<(&str, &str), Vec<&Value>> = Default::default();
    for f in findings {
        let event = s(f, "event_id")?;
        if !events_in_chain.contains(event) {
            return Err("a finding isn't about an event in the chain".into());
        }
        if let Some(seal) = f["seal"].as_str() {
            if seals.get(event).map(String::as_str) != Some(seal) {
                return Err(format!(
                    "a finding of event {event} doesn't come from its seal in the chain"
                ));
            }
            groups.entry((event, seal)).or_default().push(f);
        } else if seals.contains_key(event) {
            // The event's findings are sealed in the run: an unsealed one
            // was added after the fact.
            return Err(format!("a finding of event {event} isn't in its seal"));
        }
    }
    let mut findings_sealed = 0;
    for ((event, seal), group) in &groups {
        if group.iter().any(|f| f["redacted"].as_bool() != Some(false)) {
            continue;
        }
        if sha256(findings_seal(event, group)?.as_bytes()) != *seal {
            return Err(format!(
                "the findings of event {event} don't match their seal (changed after sealing)"
            ));
        }
        findings_sealed += group.len();
    }
    // …and no sealed findings were left out.
    if version >= 2 {
        for (event, seal) in &seals {
            if !groups.contains_key(&(event.as_str(), seal.as_str()))
                && sha256(findings_seal(event, &[])?.as_bytes()) != *seal
            {
                return Err(format!("the findings of event {event} were left out"));
            }
        }
    }
    Ok(Report {
        version,
        fingerprint: sha256(key.as_bytes()),
        public_key: key_hex.to_ascii_lowercase(),
        key_pinned: expected_key.is_some(),
        findings: findings.len(),
        findings_sealed,
        key_id: key_id(&key),
        first_seq,
        last_seq,
        records: ledger.len(),
        checkpoints: checkpoints.len(),
        receipts: receipts.len(),
        signed_receipts,
        events: events.len(),
        sessions: manifest["sessions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str().map(str::to_owned))
            .collect(),
    })
}
