# Evidence bundle format (version 2)

An evidence bundle is one JSON file that proves what helmlock recorded for a session or a time range. Anyone can check it offline, without helmlock, using SHA-256, Ed25519 and canonical JSON. This page is the specification, so a third verifier can be written from it.

```bash
helmlock evidence export --session <id> -o evidence.json   # or --days 7
helmlock evidence verify evidence.json
helmlock-verify evidence.json                               # the standalone verifier (crates/verify)
helmlock-verify --expect-key <key id> evidence.json         # …and fail unless it was signed by that key
```

Or open `crates/verify/verify.html` in a browser and choose the file. The check runs in the page with WebCrypto, and nothing is uploaded.

## Structure

```json
{
  "manifest":    { ... },
  "signature":   { "key_id": "…", "ed25519": "…" },
  "ledger":      [ { "seq": 1, "record": "<canonical JSON>", "prev_hash": "…", "hash": "…" }, ... ],
  "checkpoints": [ { "v": 1, "chain_id": "…", "seq": 5, "head_hash": "…", "count": 5, "time": 0, "key_id": "…", "sig": "…", "witnesses": [] } ],
  "receipts":    [ "<raw spool line>", ... ],
  "policies":    [ { "fingerprint": "…" } ],
  "events":      [ { "id": "…", "session_id": "…", "ts": 0, "kind": "…", ... } ],
  "findings":    [ { "event_id": "…", "ts": 0, "rule_id": "…", "title": "…", "severity": "high", "controls": ["…"], "explanation": "…", "owasp_id": null, "confidence": null, "heuristic": false, "seal": "…", "redacted": false } ],
  "public_keys": { "device": "<hex Ed25519 public key>" }
}
```

**`manifest`:**

| Field | Meaning |
|---|---|
| `format` | `"helmlock-evidence"` |
| `version` | `2` (`1` before findings were added; still accepted, see below). |
| `created` | When the bundle was made (ms since the epoch, UTC). |
| `scope` | `{"session": "<id>"}` or `{"from": ms, "to": ms}`. |
| `product_version` | The helmlock version that made it. |
| `device_key` | The device's Ed25519 public key, hex (64 characters). |
| `chain` | `{first_seq, last_seq, first_prev_hash}`: the run of ledger records included. |
| `sessions` | Session ids in those records. |
| `counts` | `{records, checkpoints, receipts, events, findings}`. |
| `sections` | SHA-256 (hex) of the canonical JSON of each section: `ledger`, `checkpoints`, `receipts`, `policies`, `events`, `findings`. |

**Canonical JSON** is RFC 8785 (JCS): object keys sorted by UTF-16 code units, no whitespace, ES6 number and string serialization. Every number in a bundle is an integer within ±2⁵³.

**Key ids** are the first 16 hex digits of SHA-256 of the 32-byte public key.

## Verification

A bundle is valid only if every step passes:

1. **Manifest:** `format` and `version` are as above. `signature.key_id` is the id of `device_key`, and `signature.ed25519` is a valid Ed25519 signature by `device_key` over the canonical JSON of `manifest`.
2. **Sections:** for each section, SHA-256 of its canonical JSON equals `manifest.sections[name]`.
3. **Ledger:** records are consecutive from `chain.first_seq` to `chain.last_seq`. For each row:
   - `prev_hash` equals the previous row's `hash` (the first row's equals `chain.first_prev_hash`);
   - `record` is canonical JSON whose `seq` equals the row's;
   - `hash` = SHA-256 of the UTF-8 bytes of `record` followed by `prev_hash` (as lowercase hex text).
4. **Checkpoints:** each checkpoint's `key_id` is the device key's id. Its `sig` is a valid Ed25519 signature over the canonical JSON of `{v, chain_id, seq, head_hash, count, time, key_id}`. A checkpoint whose `seq` falls in the run has `head_hash` equal to that record's hash, and **at least one checkpoint is at `chain.last_seq`**: the run ends at a signed head, so it can't have been truncated.
5. **Receipts:** SHA-256 of each receipt string's UTF-8 bytes equals the `raw` field of some record in the run. A receipt with a `sig` object (`ask`, `block` and approval steps) carries a valid Ed25519 signature by the device key over the canonical JSON of the receipt without its `sig` and `v` fields.
6. **Events:** each event's `id` appears in some record's `events` list. Events are redacted previews, included for context: what's proven is that they came from records in the chain, not their text.
7. **Findings** (version 2): see below.
8. **Expected key** (optional, `--expect-key` or the page's "Expected signing key" box): `device_key` must match the key given by the person verifying, as a key id (16 hex digits), a fingerprint (SHA-256 of the public key, 64 hex digits) or the public key itself (64 hex digits). Without it, the check is **self-attested**: the bundle is consistent with the key it carries, and anyone can make a key. The verifiers then say so and print the key id and fingerprint to compare.

### Findings

Each entry is one rule's finding on one event: `event_id`, `ts` (the event's time, ms), `rule_id`, `title`, `severity` (`info`, `low`, `medium`, `high`, `critical`), `controls` (control ids, e.g. `SOC2:CC6.1`), `explanation`, `owasp_id`, `confidence` (`low`, `medium`, `high` or null), `heuristic`, `seal` and `redacted`. `title` and `explanation` are redacted like every other text in a bundle.

The ledger seals derived rows (`docs/event-schema.md`, "Seals"): a record with `source` `seal` or `seal.backfill` and `origin` `findings/<event id>` whose `raw` is SHA-256 of the canonical JSON

```json
{"key": "<event id>", "rows": [{"confidence": …, "controls": "<the controls array as compact JSON text>", "explanation": …, "heuristic": 0, "owasp_id": …, "rule_id": …, "severity": <0-5>, "title": …}, …], "table": "findings"}
```

with rows ordered by `rule_id` and `severity` as its rank (`info` 1 … `critical` 5). A bundle exports, for each event, the rows of its **latest seal in the run** (`seal` is that record's `raw`), or, for rows never sealed, the current rows with `seal` null. Verification:

- each finding's `event_id` appears in some record's `events` list;
- a finding with a `seal` names the latest findings seal of its event in the run;
- for each event and seal whose findings all have `redacted: false`, the seal JSON rebuilt from them hashes to `seal`: a finding edited, added or removed after it was sealed fails;
- every findings seal in the run whose rows aren't empty has its findings in the bundle (none left out).

Findings with `redacted: true` (redaction changed their text) or `seal: null` are only shown to be about an event in the chain; the verifiers count how many findings matched their seal.

### Older bundles

Version 1 bundles (no `findings` section, no `findings` section hash) still verify, with steps 1 to 6 and 8. Bundles from before the rename (`format` `glassbox-evidence`) too.

## What a valid bundle shows, and what it doesn't

**It shows:**
- Nothing in the run of records was edited, removed, reordered or cut off after the device signed its checkpoints.
- The receipts (decisions, approvals, integrity events) are records of that run.
- Signed receipts are attributable to the device key.
- Findings whose rows match their seal are what helmlock recorded for that event when it sealed them.
- With an expected key: the bundle was signed by that key.

**It doesn't show:**
- **That the device key belongs to whom you think,** unless you pass the key you expect (`--expect-key`). Get it out of band: the key id `helmlock evidence export -o <file>` prints on the machine itself (it's also `signature.key_id` in any bundle you exported there yourself), or the key a team server pinned for the device when it first synced (`device_keys`, `docs/team-policy.md`).
- **That the owner of the machine didn't rewrite and re-sign everything before exporting.** A key kept on the same machine can't prevent that (see the threat model). External witnesses are a later feature.
- **The policy text behind a fingerprint.** Only fingerprints are included, since older policy texts aren't kept.

## Scope details

- A bundle's run starts at the first record in scope and ends at the **first checkpoint at or after** the last record in scope. Export signs a checkpoint at the head first, so a fresh export always ends at a checkpoint.
- The run can include records of other sessions recorded in between, because the chain must be contiguous. Those appear as ledger records: hashes, origins and session ids, not content.
