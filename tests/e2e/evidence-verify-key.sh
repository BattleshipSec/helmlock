#!/usr/bin/env bash
# The standalone verifier, `helmlock-verify`, with and without
# --expect-key: a good bundle; the right key as id, fingerprint, public key
# or file; a wrong key; and a bundle tampered with and then re-signed by a
# different key, which verifies only as self-attested (and says so, with the
# other key's id) and fails against the expected key. `helmlock evidence
# verify --expect-key` must agree.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/evidence.sh"
e2e_setup
ev_verify_bin

ev_bundle sess-key-1 good.json

# --- A good bundle, no expected key: verified, but self-attested -----------
hv good.json
expect_rc 0
expect_contains "$out" "VERIFIED: ledger records"
expect_contains "$out" "(1 signed)"
expect_contains "$out" "self-attested"
expect_contains "$out" "Signed by device key $EV_KEY_ID (fingerprint $EV_FPR)"
expect_contains "$out" "--expect-key"

# --- The right key, in every accepted form ----------------------------------
upper="$(tr '[:lower:]' '[:upper:]' <<<"$EV_KEY_ID")"
printf '%s\n' "$EV_FPR" >key.txt
for k in "$EV_KEY_ID" "$EV_FPR" "$EV_KEY" "$upper" key.txt; do
    hv --expect-key "$k" good.json
    expect_rc 0 "expect-key $k"
    expect_contains "$out" "Signed by the expected key $EV_KEY_ID (fingerprint $EV_FPR)"
    expect_not_contains "$out" "self-attested"
    hl evidence verify --expect-key "$k" good.json
    expect_rc 0 "cli expect-key $k"
    expect_not_contains "$out" "self-attested"
done
# The flag may also come after the file.
hv good.json --expect-key "$EV_KEY_ID"
expect_rc 0

# --- A wrong key ---------------------------------------------------------------
other="$(printf '%016x' 12345)"
hv --expect-key "$other" good.json
expect_rc 1
expect_contains "$out" "NOT VERIFIED: the bundle was signed by key $EV_KEY_ID, not the expected key"
hl evidence verify --expect-key "$other" good.json
expect_rc 1
expect_contains "$out" "not the expected key"
# A prefix of the right key id isn't the key. The last digit must differ
# from the real one, or the "wrong" key is the real prefix (1 run in 16).
[[ "${EV_FPR:15:1}" == 0 ]] && alt=1 || alt=0
hv --expect-key "${EV_FPR:0:15}$alt" good.json
[[ "$rc" != 0 ]] || fail "a 16-digit non-prefix verified"

# --- Bad usage: exit 2 and a hint, never "verified" -------------------------------
for k in zz "${EV_KEY_ID:0:8}" "g${EV_KEY_ID:1}"; do
    hv --expect-key "$k" good.json
    expect_rc 2 "malformed key $k"
    expect_contains "$out" "--expect-key needs"
    hl evidence verify --expect-key "$k" good.json
    expect_rc 2 "cli malformed key $k"
    expect_contains "$out" "--expect-key needs"
done
hv
expect_rc 2
expect_contains "$out" "usage: helmlock-verify"
hv missing.json
expect_rc 2
printf 'not json' >junk.json
hv junk.json
expect_rc 1

# --- Tampered, not re-signed: fails either way -------------------------------
ev_tamper good.json tampered.json --edit-event-text "nothing happened"
hv tampered.json
expect_rc 1
expect_contains "$out" "NOT VERIFIED"
hv --expect-key "$EV_KEY_ID" tampered.json
expect_rc 1

# --- Tampered, then re-signed by a different key ---------------------------------
# Every hash and signature is consistent again, receipts included. Without an
# expected key that's indistinguishable from a real bundle, so the verifier
# must say it's self-attested and name the other key; with the expected key
# it must fail.
attacker="$(ev_tamper good.json resigned.json --edit-event-text "nothing happened" --resign keys)"
[[ "$attacker" =~ ^[0-9a-f]{16}$ && "$attacker" != "$EV_KEY_ID" ]] || fail "re-sign key id: $attacker"
[[ "$(ev_json 'j["events"][0]["text"]' "$(cat resigned.json)")" == "nothing happened" ]] || fail "the re-signed bundle isn't tampered"
hv resigned.json
expect_rc 0
expect_contains "$out" "self-attested"
expect_contains "$out" "Signed by device key $attacker"
expect_not_contains "$out" "$EV_KEY_ID"
expect_contains "$out" "(1 signed)"
for k in "$EV_KEY_ID" "$EV_FPR" "$EV_KEY" key.txt; do
    hv --expect-key "$k" resigned.json
    expect_rc 1 "re-signed, expect-key $k"
    expect_contains "$out" "NOT VERIFIED: the bundle was signed by key $attacker, not the expected key"
    hl evidence verify --expect-key "$k" resigned.json
    expect_rc 1 "cli re-signed, expect-key $k"
    expect_contains "$out" "not the expected key"
done
hl evidence verify resigned.json
expect_rc 0
expect_contains "$out" "self-attested"
expect_contains "$out" "$attacker"
# …and the attacker's own key does pin it: pinning proves who signed, no more.
hv --expect-key "$attacker" resigned.json
expect_rc 0

# --- Older bundles still verify (docs/evidence-format.md, "Older bundles") -----
fx="$E2E_ROOT/crates/verify/tests/fixtures"
for f in sample-bundle.json sample-bundle-v1.json legacy-glassbox-bundle.json; do
    hv "$fx/$f"
    expect_rc 0 "fixture $f"
    expect_contains "$out" "VERIFIED"
done

e2e_done
