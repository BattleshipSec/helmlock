#!/usr/bin/env bash
# `helmlock evidence export` and `helmlock evidence verify`: a fresh bundle
# for a session (and for the last days) verifies, with a signed block
# receipt, sealed findings and redacted events; every kind of tampering is
# caught. Key pinning and re-signing are evidence-verify-key.sh.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/evidence.sh"
e2e_setup

ev_bundle sess-bundle-1 b.json
b="$(cat b.json)"

# The manifest, as docs/evidence-format.md describes it.
[[ "$(ev_json 'sorted(j)' "$b")" == '["checkpoints", "events", "findings", "ledger", "manifest", "policies", "public_keys", "receipts", "signature"]' ]] ||
    fail "bundle sections: $(ev_json 'sorted(j)' "$b")"
[[ "$(ev_json 'sorted(j["manifest"])' "$b")" == '["chain", "counts", "created", "device_key", "format", "product_version", "scope", "sections", "sessions", "version"]' ]] ||
    fail "manifest fields: $(ev_json 'sorted(j["manifest"])' "$b")"
[[ "$(ev_json '[j["manifest"]["format"], j["manifest"]["version"], j["manifest"]["scope"]]' "$b")" == '["helmlock-evidence", 2, {"session": "sess-bundle-1"}]' ]] ||
    fail "manifest header"
[[ "$(ev_json 'all(j["manifest"]["counts"][k] == len(j[s]) for k, s in [("records","ledger"),("checkpoints","checkpoints"),("receipts","receipts"),("events","events"),("findings","findings")])' "$b")" == true ]] ||
    fail "manifest counts don't match the sections"
[[ "$(ev_json 'j["public_keys"]["device"] == j["manifest"]["device_key"] and len(j["manifest"]["device_key"]) == 64' "$b")" == true ]] ||
    fail "public_keys.device"
[[ "$(ev_json 'j["checkpoints"][-1]["seq"] == j["manifest"]["chain"]["last_seq"]' "$b")" == true ]] ||
    fail "the run doesn't end at a checkpoint"
[[ "$(ev_json 'sum(1 for r in j["receipts"] if "\"sig\"" in r)' "$b")" -ge 1 ]] || fail "no signed receipt in the bundle"
[[ "$(ev_json 'sorted({f["rule_id"] for f in j["findings"]})' "$b")" == *secret-read.env-file* ]] || fail "findings: no .env finding"
[[ "$(ev_json 'all(f["seal"] for f in j["findings"])' "$b")" == true ]] || fail "unsealed findings in a fresh bundle"
# Event previews are redacted; the bundle never carries the secret.
expect_not_contains "$b" "$EV_AWS_KEY"
expect_not_contains "$b" "$EV_GH_TOKEN"
expect_contains "$b" "[REDACTED:"

hl evidence verify b.json
expect_rc 0
expect_contains "$out" "VERIFIED: ledger records"
expect_contains "$out" "(1 signed)"
expect_contains "$out" "matched to their seal"
expect_contains "$out" "self-attested"
expect_contains "$out" "$EV_KEY_ID"
expect_contains "$out" "$EV_FPR"

# Last-days scope: the same chain, scope {from, to}.
hl evidence export --days 1 -o days.json
expect_rc 0
[[ "$(ev_json 'sorted(j["manifest"]["scope"])' "$(cat days.json)")" == '["from", "to"]' ]] || fail "days scope"
hl evidence verify days.json
expect_rc 0
# Standard output (no -o) is the bundle itself.
hl evidence export --session sess-bundle-1
expect_rc 0
printf '%s' "$out" >stdout.json
hl evidence verify stdout.json
expect_rc 0

# Usage errors.
hl evidence export
expect_rc 1
expect_contains "$out" "--session ID or --days N"
hl evidence export --session no-such-session -o none.json
expect_rc 1
expect_contains "$out" "nothing was recorded"
[[ ! -e none.json ]] || fail "an empty scope wrote a bundle"
hl evidence verify missing.json
[[ "$rc" != 0 ]] || fail "verifying a missing file succeeded"
printf 'not json' >junk.json
hl evidence verify junk.json
[[ "$rc" != 0 ]] || fail "verifying junk succeeded"

# Tampering, without re-signing: each is caught by its own check.
check_bad() { # file, expected reason
    hl evidence verify "$1"
    expect_rc 1
    expect_contains "$out" "NOT VERIFIED"
    expect_contains "$out" "$2"
}
ev_tamper b.json t-event.json --edit-event-text "nothing happened"
check_bad t-event.json "the \`events\` section was changed"
ev_tamper b.json t-finding.json --edit-finding "harmless"
check_bad t-finding.json "the \`findings\` section was changed"
ev_tamper b.json t-receipt.json --edit-receipt
check_bad t-receipt.json "the \`receipts\` section was changed"
ev_tamper b.json t-trunc.json --truncate 1
check_bad t-trunc.json "section was changed"
# A rewritten manifest signed by another key: the checkpoints still name the
# device key, so the chain no longer verifies.
ev_tamper b.json t-manifest.json --edit-event-text "nothing happened" --resign keys-m --manifest-only >/dev/null
check_bad t-manifest.json "checkpoint"
# A full re-sign that changes a sealed finding: the seal in the chain no
# longer matches the finding.
ev_tamper b.json t-seal.json --edit-finding "harmless" --resign keys-s >/dev/null
check_bad t-seal.json "don't match their seal"
# Swapping the manifest's signature for one from another key.
python3 -I - b.json t-sig.json <<'PY'
import json, sys
b = json.load(open(sys.argv[1]))
s = b["signature"]["ed25519"]
b["signature"]["ed25519"] = ("0" if s[0] != "0" else "1") + s[1:]
json.dump(b, open(sys.argv[2], "w"))
PY
check_bad t-sig.json "signature is invalid"

e2e_done
