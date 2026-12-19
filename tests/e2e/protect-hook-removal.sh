#!/usr/bin/env bash
# docs/bypass-catalog.md tier-B rows "Remove helmlock's hook outside the
# hook" and "Switch hooks off outside the hook": a script (this test) edits
# the agents' settings directly. `doctor` fails, `doctor --fix` restores a
# removed hook but never a switch-off, and `helmlock up`'s settings watcher
# records integrity.hook_removed / hook_restored, once per transition, and
# chains them in the ledger.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/protect.sh"
e2e_setup
export HELMLOCK_DATA_DIR="$HOME/.local/share/helmlock"
mkdir -p "$HOME/.claude" "$HOME/.codex" "$HOME/.gemini"
printf '[features]\nweb_search = true\n' >"$HOME/.codex/config.toml"
S="$HOME/.claude/settings.json"
hl install --agent claude-code --agent codex --agent gemini-cli
expect_rc 0 "install"
expect_contains "$(pt_integrity_kinds)" "hook_installed"
hl doctor
expect_rc 0 "doctor after install"
expect_contains "$out" "Claude Code: hooks intact"

# Remove the PreToolUse hook outside the hook path.
pt_json_edit "$S" 'del d["hooks"]["PreToolUse"]'
hl doctor
expect_rc 1 "doctor with a removed hook"
expect_contains "$out" "hook is missing for PreToolUse"
hl doctor --fix
expect_contains "$out" "reinstalling helmlock's hooks for Claude Code"
hl doctor
expect_rc 0 "doctor after --fix"
expect_contains "$out" "Claude Code: hooks intact"

# The matcher narrowed (the hook stays but never runs): `install` would
# change it, so doctor reports it and --fix restores it.
pt_json_edit "$S" 'd["hooks"]["PreToolUse"][0]["matcher"] = "NoSuchTool"'
hl doctor
[[ "$out" == *"Claude Code: hooks intact"* ]] && fail "doctor should notice a narrowed matcher: $out"
hl doctor --fix
hl doctor
expect_contains "$out" "Claude Code: hooks intact"

# Switch-offs: Claude Code disableAllHooks, Codex features.hooks = false,
# Gemini hooksConfig, and a project's own settings. --fix never removes them.
pt_json_edit "$S" 'd["disableAllHooks"] = True'
hl doctor
expect_rc 1 "doctor with disableAllHooks"
expect_contains "$out" '`disableAllHooks` is true'
hl doctor --fix
grep -q disableAllHooks "$S" || fail "--fix must not remove the user's switch-off"
expect_contains "$out" "helmlock never changes it"
pt_json_edit "$S" 'del d["disableAllHooks"]'

printf '[features]\nweb_search = true\nhooks = false\n' >"$HOME/.codex/config.toml"
hl doctor
expect_rc 1 "doctor with Codex features.hooks = false"
expect_contains "$out" '`features.hooks` is false'
printf '[features]\nweb_search = true\n' >"$HOME/.codex/config.toml"

pt_json_edit "$HOME/.gemini/settings.json" 'd["hooksConfig"] = {"disabled": ["helmlock"]}'
hl doctor
expect_rc 1 "doctor with Gemini hooksConfig.disabled"
expect_contains "$out" "hooksConfig.disabled"
pt_json_edit "$HOME/.gemini/settings.json" 'd.pop("hooksConfig")'

mkdir -p "$E2E_TMP/.claude"
printf '{"disableAllHooks": true}\n' >"$E2E_TMP/.claude/settings.local.json"
hl doctor
expect_rc 1 "doctor with a project-level switch-off"
expect_contains "$out" ".claude/settings.local.json"
rm -f "$E2E_TMP/.claude/settings.local.json"
hl doctor
expect_rc 0 "doctor clean again"

# The watcher in `helmlock up` records removal and restoration, once each.
pt_up || { e2e_done; exit; }
pt_json_edit "$S" 'del d["hooks"]["PreToolUse"]'
wait_for '[[ "$(pt_integrity_kinds)" == *hook_removed* ]]' 20 || fail "up should record hook_removed within about 5 s"
expect_contains "$(cat "$E2E_TMP/up.log")" "Claude Code"
sleep 6 # another watcher pass: no second event for the same state
removed="$(pt_integrity_kinds | grep -o hook_removed | wc -l)"
[[ "$removed" == 1 ]] || fail "hook_removed should be recorded once per transition, got $removed"
hl install --agent claude-code
wait_for '[[ "$(pt_integrity_kinds)" == *hook_restored* ]]' 20 || fail "up should record hook_restored"
# A switch-off appearing is a removal too.
pt_json_edit "$S" 'd["disableAllHooks"] = True'
wait_for '[[ "$(pt_integrity_kinds | grep -o hook_removed | wc -l)" == 2 ]]' 20 || fail "a switch-off should record hook_removed"
pt_json_edit "$S" 'del d["disableAllHooks"]'
wait_for '[[ "$(pt_integrity_kinds | grep -o hook_restored | wc -l)" == 2 ]]' 20 || fail "removing the switch-off should record hook_restored"
kill "$PT_UP_PID" 2>/dev/null; wait "$PT_UP_PID" 2>/dev/null

# Catalog row "Kill helmlock up (the watcher)": missed while it's down,
# but doctor still sees it, and the next `up` records it at once.
pt_json_edit "$S" 'del d["hooks"]["PreToolUse"]'
sleep 6
[[ "$(pt_integrity_kinds | grep -o hook_removed | wc -l)" == 2 ]] || fail "nothing records a removal while up is down"
hl doctor
expect_rc 1 "doctor while up is down"
pt_up || { e2e_done; exit; }
wait_for '[[ "$(pt_integrity_kinds | grep -o hook_removed | wc -l)" == 3 ]]' 20 || fail "the next up records the removal"
hl doctor --fix
wait_for '[[ "$(pt_integrity_kinds | grep -o hook_restored | wc -l)" == 3 ]]' 20 || fail "the repair is recorded"
kill "$PT_UP_PID" 2>/dev/null; wait "$PT_UP_PID" 2>/dev/null

# The events are chained in the ledger and kept in integrity_events.
hl import
kinds="$(pt_sql "select group_concat(kind, ' ') from (select kind from integrity_events order by rowid)")"
for k in hook_installed hook_removed hook_restored; do
    expect_contains "$kinds" "$k"
done
hl verify
expect_rc 0 "verify after the integrity events"

# Uninstalling records hook_uninstalled.
hl install --remove --agent claude-code
expect_contains "$(pt_integrity_kinds)" "hook_uninstalled"

e2e_done
