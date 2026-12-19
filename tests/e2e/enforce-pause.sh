#!/usr/bin/env bash
# pause / resume: a pause suspends enforcement (not recording) in every
# agent, receipts say what would have happened, a hand-edited pause file
# pauses nothing, self-protection stays on, and resume restores enforcement.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
e2e_setup
source "$E2E_ROOT/tests/e2e/helpers/enforce.sh"

D="$HELMLOCK_DATA_DIR"
standard_rules
install_all

hl resume
expect_rc 0

hl pause --for 0m
expect_rc 1
hl pause --for soon
expect_rc 1
[[ -e "$D/pause.json" ]] && fail "a refused pause wrote a pause file"

hl pause --for 30m --reason "incident 42"
expect_rc 0
expect_contains "$out" "Enforcement paused until"
grep -q '"kind":"pause"' "$D/spool/helmlock-integrity.jsonl" || fail "no pause integrity event"
grep -q 'incident 42' "$D/spool/helmlock-integrity.jsonl" || fail "pause reason not recorded"

# Paused: block and ask let the action run, and say what would have happened.
for a in "${ENFORCE_AGENTS[@]}"; do
    for cmd in "$CMD_BLOCK" "$CMD_ASK"; do
        hook_shell "$a" "$cmd" sess-pause-1
        expect_hrc 0 "" "$a paused: $cmd"
        expect_not_contains "$hout" '"permissionDecision"'
        expect_not_contains "$hout" '"permission":"deny"'
        expect_not_contains "$hout" '"permission":"ask"'
        expect_contains "$hout" "enforcement is paused; this would have been"
    done
    hook_shell "$a" "$CMD_BLOCK" sess-pause-1
    expect_contains "$hout" 'would have been `block`'
    hook_shell "$a" "$CMD_ALLOW" sess-pause-1
    expect_verdict "$a" allow "paused, harmless command"
done
# Recording continues; receipts say paused and not enforced.
r="$(cat "$D"/spool/*sess-pause-1.jsonl | grep '"type":"decision"' | grep '"decision":"block"')"
[[ -n "$r" ]] || fail "no block receipt while paused"
expect_contains "$r" '"enforced":false'
expect_contains "$r" '"paused":true'
grep -h '"type":"decision"' "$D"/spool/*sess-pause-1.jsonl | grep -q '"enforced":true' && fail "a paused decision was enforced"
hl policy test "$CMD_BLOCK"
expect_rc 0
expect_contains "$out" "paused"

# Self-protection stays on while paused: an agent can't resume, extend or
# change the policy through its tools.
for cmd in "helmlock resume" "helmlock pause --for 24h" "helmlock policy set secret-read.ssh observe"; do
    hook_shell claude-code "$cmd" sess-pause-1
    expect_verdict claude-code block "self-protection while paused: $cmd"
    hook_shell codex "$cmd" sess-pause-1
    expect_verdict codex block "self-protection while paused: $cmd"
done

# A hand-edited pause file (a longer pause, a new reason) pauses nothing.
cp "$D/pause.json" "$E2E_TMP/pause.good"
python3 - "$D/pause.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
d["until"] += 3600 * 1000
json.dump(d, open(p, "w"))
PY
hook_shell codex "$CMD_BLOCK" sess-pause-2
expect_verdict codex block "extended pause file"
python3 - "$D/pause.json" "$E2E_TMP/pause.good" <<'PY'
import json, sys
d = json.load(open(sys.argv[2]))
d["reason"] = "changed by hand"
json.dump(d, open(sys.argv[1], "w"))
PY
hook_shell gemini-cli "$CMD_BLOCK" sess-pause-2
expect_verdict gemini-cli block "pause file with an edited reason"
cp "$E2E_TMP/pause.good" "$D/pause.json"
hook_shell gemini-cli "$CMD_BLOCK" sess-pause-2
expect_hrc 0 "" "genuine pause file"
expect_contains "$hout" "enforcement is paused"

# Resume: enforced again everywhere.
hl resume
expect_rc 0
expect_contains "$out" "Enforcement resumed"
[[ -e "$D/pause.json" ]] && fail "resume left the pause file"
grep -q '"kind":"resume"' "$D/spool/helmlock-integrity.jsonl" || fail "no resume integrity event"
for a in "${ENFORCE_AGENTS[@]}"; do
    hook_shell "$a" "$CMD_BLOCK" sess-pause-3
    expect_verdict "$a" block "after resume"
done

# At most 24 hours.
hl pause --for 30h
expect_rc 0
expect_contains "$out" "at most 24 hours"
python3 - "$D/pause.json" <<'PY' || fail "pause longer than 24 h"
import json, sys
d = json.load(open(sys.argv[1]))
assert d["until"] - d["since"] <= 24 * 3600 * 1000
PY
hl resume

# A pause that ended doesn't pause anything (simulate one that expired:
# a pause written for 1 s).
hl pause --for 1s
expect_rc 0
sleep 1.2
hook_shell copilot-cli "$CMD_BLOCK" sess-pause-4
expect_verdict copilot-cli block "after the pause expired"

e2e_done
