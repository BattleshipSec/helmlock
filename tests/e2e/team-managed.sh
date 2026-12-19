#!/usr/bin/env bash
# `helmlock install --managed` into a temporary system root (never the real
# system paths): what it writes, what it refuses, `doctor --managed`, the
# floor holding from the managed copy (through the installed hook command
# itself), login pinned to the managed server and key, and --remove.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/team.sh"
e2e_setup
team_require psql
team_server_start
team_org rogue
rogue_org="$TEAM_ORG"
hls policy key --org "$rogue_org"
rogue_key="$(head -1 <<<"$out")"
team_org mgd
team_user dev member
printf '[decisions]\n"secret-read.ssh" = "block"\n' >policy.toml
hls policy push --org "$TEAM_ORG" --no-pause policy.toml
hls policy key --org "$TEAM_ORG"
key="$(head -1 <<<"$out")"
team_psql -c "SELECT document FROM glassbox_control.org_policies WHERE org_id = '$TEAM_ORG' AND version = 1" >org-policy.json

root="$E2E_TMP/root"
mdir="$root/etc/helmlock"
# Only ever under $root. Paths a managed install would use on this machine
# must stay as they were.
system_paths=(/etc/helmlock /etc/claude-code /etc/codex/hooks.json /etc/cursor/hooks.json
    /etc/gemini-cli/system-settings.json /etc/github-copilot/policy.d/helmlock.json)
before_sys="$(ls -la --time-style=+%s "${system_paths[@]}" 2>&1)"
managed() { hl install --managed --system-root "$root" "$@"; }
args=(--server "$TEAM_URL" --org "$TEAM_ORG" --policy-key "$key")

# Refusals write nothing.
managed "${args[@]}" --policy-file org-policy.json --dry-run
expect_rc 0
expect_contains "$out" "would write $mdir/managed.toml"
[[ ! -e "$root" ]] || fail "--dry-run wrote something"
managed --server "$TEAM_URL" --org "$TEAM_ORG" --policy-key "$rogue_key" --policy-file org-policy.json
expect_rc 1
expect_contains "$out" "isn't signed by --policy-key"
managed --server "$TEAM_URL" --org "$rogue_org" --policy-key "$key" --policy-file org-policy.json
expect_rc 1
expect_contains "$out" "is for organization $TEAM_ORG"
managed --server "http://example.test" --org "$TEAM_ORG" --policy-key "$key"
expect_rc 1
expect_contains "$out" "--server must be an https:// URL"
managed --server "$TEAM_URL" --org "$TEAM_ORG" --policy-key "not-a-key"
expect_rc 1
expect_contains "$out" "isn't a valid key"
managed --server "$TEAM_URL" --policy-file org-policy.json
expect_rc 1
expect_contains "$out" "needs --policy-key"
[[ ! -e "$root" ]] || fail "a refused install wrote something"

# An existing Codex hooks file keeps its own entries.
mkdir -p "$root/etc/codex"
echo '{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"other-tool check"}]}]}}' >"$root/etc/codex/hooks.json"

managed "${args[@]}" --policy-file org-policy.json --no-pause --lock
expect_rc 0
expect_contains "$out" "Managed install done"
for f in usr/local/bin/helmlock etc/helmlock/managed.toml etc/helmlock/org-policy.json \
    etc/claude-code/managed-settings.d/helmlock.json etc/codex/hooks.json etc/cursor/hooks.json \
    etc/gemini-cli/system-settings.json etc/github-copilot/policy.d/helmlock.json; do
    [[ -f "$root/$f" ]] || fail "missing /$f"
done
toml="$(cat "$mdir/managed.toml")"
expect_contains "$toml" "server = \"$TEAM_URL\""
expect_contains "$toml" "org = \"$TEAM_ORG\""
expect_contains "$toml" "policy_key = \"$key\""
expect_contains "$toml" "allow_pause = false"
[[ "$(stat -c %a "$mdir/managed.toml")" == 644 ]] || fail "managed.toml isn't 644"
claude="$root/etc/claude-code/managed-settings.d/helmlock.json"
[[ "$(jq -r .allowManagedHooksOnly "$claude")" == true ]] || fail "--lock didn't set allowManagedHooksOnly"
codex="$root/etc/codex/hooks.json"
jq -e '[.. | .command? // empty | select(. == "other-tool check")] | length == 1' "$codex" >/dev/null ||
    fail "the existing Codex hook was dropped"
[[ "$(ls "$root/etc/codex" | wc -l)" -ge 2 ]] || fail "no backup of the existing Codex file"
hook_cmd="$(jq -r '[.hooks.PreToolUse[].hooks[] | select(.command | contains(" hook")) | .command][0]' "$codex")"
expect_contains "$hook_cmd" "$root/usr/local/bin/helmlock"
expect_contains "$hook_cmd" "--managed-dir"
expect_not_contains "$hook_cmd" "--data-dir"
jq -e '[.hooks.PreToolUse[].hooks[] | select(.command | contains(" hook")) | .onFailure][0] == "block"' "$codex" >/dev/null ||
    fail "the Codex pre-tool hook doesn't fail closed"

# Installing again changes nothing harmful (idempotent).
managed "${args[@]}" --policy-file org-policy.json --no-pause --lock
expect_rc 0
n_pre="$(jq '[.hooks.PreToolUse[].hooks[] | select(.command | contains(" hook --managed-dir"))] | length' "$codex")"
[[ "$n_pre" == 1 ]] || fail "a second install duplicated the pre-tool hook ($n_pre)"

# doctor --managed: complete and root-owned; a group-writable file or
# binary fails it.
hl --managed-dir "$mdir" doctor --managed
expect_contains "$out" "organization policy version 1 verifies"
expect_contains "$out" "Codex CLI: managed hooks in $codex"
expect_contains "$out" "the hooks' binary $root/usr/local/bin/helmlock exists"
if [[ "$(id -u)" == 0 ]]; then
    expect_rc 0
    expect_contains "$out" "out of users' reach"
    chmod g+w "$codex"
    hl --managed-dir "$mdir" doctor --managed
    expect_rc 1
    expect_contains "$out" "$codex is writable by group or others"
    chmod g-w "$codex"
    chmod g+w "$root/usr/local/bin/helmlock"
    hl --managed-dir "$mdir" doctor --managed
    expect_rc 1 "a group-writable hooks binary"
    expect_contains "$out" "$root/usr/local/bin/helmlock is writable by group or others"
    chmod g-w "$root/usr/local/bin/helmlock"
else
    # Not root (CI): the staged files are the user's own, which doctor flags.
    expect_rc 1
    expect_contains "$out" "$root/usr/local/bin/helmlock is owned by uid $(id -u), not root"
fi
cp "$mdir/org-policy.json" policy.bak
jq -c '.policy |= sub("block"; "observe")' policy.bak >"$mdir/org-policy.json"
hl --managed-dir "$mdir" doctor --managed
expect_rc 1
expect_contains "$out" "doesn't verify with the pinned key"
cp policy.bak "$mdir/org-policy.json"

# The floor holds from the managed copy, before any login or sync, through
# the very hook command the install wrote; the user can't loosen or pause.
data="$(laptop_data lap)"
laptop_env lap
mkdir -p "$data"
printf 'disable = ["secret-read.ssh"]\n' >"$data/rules.toml"
payload='{"session_id":"sess-managed","hook_event_name":"PreToolUse","cwd":"/tmp/demo","tool_name":"Bash","tool_use_id":"t1","tool_input":{"command":"cat ~/.ssh/id_rsa"}}'
run_hook() { printf '%s' "$payload" | env "${LAPTOP_ENV[@]}" bash -c "$hook_cmd" >hook.out 2>&1; }
run_hook
[[ "$?" == 2 ]] || fail "the installed hook didn't block: $(cat hook.out)"
laptop lap --managed-dir "$mdir" pause --for 5m
expect_rc 1
expect_contains "$out" "doesn't allow pausing"

# Login: only to the pinned server, and only if its key is the pinned one.
laptop lap --managed-dir "$mdir" login "http://localhost:9"
expect_rc 1
expect_contains "$out" "this computer is managed: log in to $TEAM_URL"
rogue_dir="$E2E_TMP/rogue-root"
hl install --managed --system-root "$rogue_dir" --server "$TEAM_URL" --org "$TEAM_ORG" --policy-key "$rogue_key" --agent codex
expect_rc 0
laptop_env lap2
login_with() { # MANAGED_DIR -> starts login; sets LOGIN_PID, LOGIN_LOG, LOGIN_CODE
    LOGIN_LOG="$E2E_TMP/login-$RANDOM.out"
    env "${LAPTOP_ENV[@]}" "$HELMLOCK_BIN" --managed-dir "$1" login "$TEAM_URL" --name "managed laptop" >"$LOGIN_LOG" 2>&1 &
    LOGIN_PID=$!
    wait_for "grep -q 'confirm the code' '$LOGIN_LOG'" 15 || fail "no login code: $(cat "$LOGIN_LOG")"
    LOGIN_CODE="$(sed -n 's/.*confirm the code \([A-Z]\{4\}-[A-Z]\{4\}\).*/\1/p' "$LOGIN_LOG")"
    team_signin dev
    team_post dev /api/v1/device/approve "{\"user_code\":\"$LOGIN_CODE\",\"approve\":true}"
}
login_with "$rogue_dir/etc/helmlock"
wait "$LOGIN_PID" && fail "login succeeded with a key other than the pinned one"
expect_contains "$(cat "$LOGIN_LOG")" "doesn't match the one your administrator pinned"
[[ ! -e "$(laptop_data lap2)/team.json" ]] || fail "a refused login saved a token"
login_with "$mdir"
wait "$LOGIN_PID" || fail "login to the pinned server failed: $(cat "$LOGIN_LOG")"

# Logging out (or deleting the user's copy) doesn't lift the managed floor.
laptop lap2 --managed-dir "$mdir" sync
expect_rc 0
laptop lap2 --managed-dir "$mdir" logout
expect_rc 0
laptop_env lap2
printf 'disable = ["secret-read.ssh"]\n' >"$(laptop_data lap2)/rules.toml"
printf '%s' "$payload" | env "${LAPTOP_ENV[@]}" bash -c "$hook_cmd" >hook.out 2>&1
[[ "$?" == 2 ]] || fail "the floor didn't hold after logout: $(cat hook.out)"

# --remove takes out helmlock's entries and files, and keeps others'.
managed --remove
expect_rc 0
[[ ! -e "$mdir/managed.toml" && ! -e "$claude" ]] || fail "--remove left helmlock's files"
jq -e '[.. | .command? // empty | select(. == "other-tool check")] | length == 1' "$codex" >/dev/null ||
    fail "--remove dropped the other tool's hook"
grep -q 'hook --managed-dir' "$codex" && fail "--remove left helmlock's Codex hook"
hl --managed-dir "$mdir" doctor --managed
expect_rc 1
expect_contains "$out" "not a managed install"

# Nothing outside the temporary roots changed.
[[ "$(ls -la --time-style=+%s "${system_paths[@]}" 2>&1)" == "$before_sys" ]] ||
    fail "a system path changed"

e2e_done
