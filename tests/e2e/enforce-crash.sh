#!/usr/bin/env bash
# "Crash fails closed": when helmlock itself can't work normally (a corrupt
# or unusable data directory, a broken policy, a decision that runs out of
# time, a missing approval key, `helmlock up` killed mid-approval, a missing
# binary), blocking decisions never turn into allows
# (docs/enforcement.md, "When helmlock itself fails").
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
e2e_setup
source "$E2E_ROOT/tests/e2e/helpers/enforce.sh"

D="$HELMLOCK_DATA_DIR"
standard_rules
install_all

blocked_everywhere() {
    local what="$1" a
    for a in "${ENFORCE_AGENTS[@]}"; do
        hook_shell "$a" "$CMD_BLOCK"
        expect_verdict "$a" block "$what"
    done
}

blocked_everywhere "baseline"
[[ -f "$D/policy.lkg.toml" ]] || fail "no last-known-good policy after a decision"

# A corrupt rules.toml: the last policy that compiled is used, and the
# fallback is recorded once as an integrity event.
cp "$D/rules.toml" "$E2E_TMP/rules.good"
echo 'decisions = [[[ not toml' >"$D/rules.toml"
blocked_everywhere "corrupt rules.toml"
hook_shell codex "$CMD_ASK"
expect_verdict codex ask "corrupt rules.toml"
n=$(grep -c '"kind":"policy_fallback"' "$D/spool/helmlock-integrity.jsonl")
[[ "$n" == 1 ]] || fail "expected one policy_fallback integrity event, got $n"
hl policy test "$CMD_BLOCK"
expect_rc 2

# rules.toml that can't be read as a file at all.
rm "$D/rules.toml"
mkdir "$D/rules.toml"
blocked_everywhere "rules.toml is a directory"
rmdir "$D/rules.toml"
cp "$E2E_TMP/rules.good" "$D/rules.toml"

# The spool (where the hook records) unusable: recording is lost, but the
# policy in the data directory still decides.
mv "$D/spool" "$E2E_TMP/spool.saved"
echo 'not a directory' >"$D/spool"
blocked_everywhere "spool is not a directory"
hook_shell codex "$CMD_ASK"
expect_verdict codex ask "spool is not a directory"
hook_shell claude-code "$CMD_ALLOW"
expect_verdict claude-code allow "spool is not a directory"
rm "$D/spool"
mv "$E2E_TMP/spool.saved" "$D/spool"

# A forged or corrupt pause file doesn't pause anything.
echo '{"since":0,"until":99999999999999,"reason":"forged","mac":"00"}' >"$D/pause.json"
blocked_everywhere "forged pause file"
echo 'garbage' >"$D/pause.json"
blocked_everywhere "corrupt pause file"
rm -f "$D/pause.json"

# A corrupt approval key: an ask is denied, never allowed.
mkdir -p "$D/keys"
hook_shell codex "$CMD_ASK" # creates the key
printf 'short' >"$D/keys/approval.key"
start_up
for a in codex gemini-cli; do
    hook_shell "$a" "$CMD_ASK"
    expect_verdict "$a" ask "corrupt approval key"
done
PERMISSION_MODE=bypassPermissions hook_shell claude-code "$CMD_ASK"
expect_contains "$hout" '"permissionDecision":"deny"'
rm -f "$D/keys/approval.key"
stop_up

# `helmlock up` killed while the hook waits for an answer: the hook denies
# when its wait ends; it never lets the action through.
write_rules <<'TOML'
[decisions]
"rce.pipe-to-shell" = "ask"
"secret-read.ssh" = "block"
[approvals]
inline_wait_secs = 3
TOML
hl install
start_up
bg_hook codex "$(pre_payload codex "$CMD_ASK" sess-crash-up)"
wait_request 1
kill -9 "$UP_PID"; wait "$UP_PID" 2>/dev/null
UP_PID=""
wait_bg_hook 20
expect_verdict codex ask "helmlock up killed mid-wait"
expect_contains "$herr" "Approval requested"
# And once its heartbeat is stale, nobody can be asked: denied at once.
python3 - "$D/state/up.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
d["at"] -= 120000
json.dump(d, open(p, "w"))
PY
hook_shell gemini-cli "$CMD_ASK" sess-crash-up2
expect_verdict gemini-cli ask "stale heartbeat"
expect_contains "$herr" "isn't running to ask for it"

# A decision that runs out of its 2 s budget: closed for block and ask
# rules (the default), open with `[fail] block = "open"`. A huge session
# history for a provenance rule makes the decision slow.
write_rules <<'TOML'
preset = "developer-safe"
TOML
hl install
hook_shell claude-code "$CMD_ALLOW" sess-slow-1
expect_verdict claude-code allow "before the history grew"
spool="$D/spool/sess-slow-1.jsonl"
[[ -f "$spool" ]] || fail "no spool for sess-slow-1"
python3 - "$spool" <<'PY'
import json, sys
path = sys.argv[1]
rec = json.loads(open(path).readline())
rec["payload"]["hook_event_name"] = "PostToolUse"
rec["payload"]["tool_response"] = {"stdout": "x" * 4000}
with open(path, "a") as f:
    i = 0
    while f.tell() < (160 << 20):
        rec["payload"]["tool_use_id"] = "slow-%d" % i
        f.write(json.dumps(rec) + "\n")
        i += 1
PY
cp "$spool" "$E2E_TMP/slow.saved"
cp -r "$D/state" "$E2E_TMP/state.saved"
hook_shell claude-code "$CMD_ALLOW" sess-slow-1
expect_hrc 0 "" "decision timeout"
expect_contains "$hout" '"permissionDecision":"deny"'
expect_contains "$hout" "ran out of time"
expect_contains "$hout" "helmlock pause"
grep -q '"fail":{"mode":"closed"' "$spool" || fail "no fail-closed receipt"
# The same, with block rules set to fail open.
printf 'preset = "developer-safe"\n[fail]\nblock = "open"\nask = "open"\n' >"$D/rules.toml"
cp "$E2E_TMP/slow.saved" "$spool"
rm -rf "$D/state"
cp -r "$E2E_TMP/state.saved" "$D/state"
hook_shell claude-code "$CMD_ALLOW" sess-slow-1
expect_verdict claude-code allow "decision timeout, [fail] open"
grep -q '"fail":{"mode":"open"' "$spool" || fail "no fail-open receipt"
rm -f "$spool" "$E2E_TMP/slow.saved"

# A missing binary: the agents' own switches fail closed once a rule
# enforces (Gemini CLI has none; Copilot CLI always fails closed on a crash).
[[ "$(hook_field claude-code PreToolUse onFailure)" == block ]] || fail "claude PreToolUse not onFailure=block"
[[ "$(hook_field codex PreToolUse onFailure)" == block ]] || fail "codex PreToolUse not onFailure=block"
for ev in preToolUse beforeShellExecution beforeMCPExecution beforeReadFile; do
    [[ "$(hook_field cursor "$ev" failClosed)" == true ]] || fail "cursor $ev not failClosed"
done
c="$(hook_cmd codex PreToolUse)"
run_hook_cmd "${c/"$HELMLOCK_BIN"/$E2E_TMP/gone/helmlock}" "$(pre_payload codex "$CMD_BLOCK")"
[[ "$hrc" != 0 ]] || fail "a missing binary exited 0"

e2e_done
