#!/usr/bin/env bash
# doctor / doctor --fix: hooks removed, partly removed, behind the policy or
# switched off are reported; --fix reinstalls what install would write and
# never touches the user's own switches or other hooks.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
e2e_setup
source "$E2E_ROOT/tests/e2e/helpers/enforce.sh"

D="$HELMLOCK_DATA_DIR"
install_all
hl doctor
expect_rc 0
for label in "Claude Code" "Codex CLI" "Cursor" "Gemini CLI" "Copilot CLI"; do
    expect_contains "$out" "[ok  ] $label: hooks intact"
done

edit_json() { # file python-statement-on-d
    python3 - "$1" "$2" <<'PY'
import json, sys
p, stmt = sys.argv[1:]
d = json.load(open(p))
exec(stmt)
json.dump(d, open(p, "w"), indent=2)
PY
}

# Damage: one event removed by hand (Codex), every hook removed (Cursor),
# Gemini's switched off by name, a foreign hook added next to ours (Claude
# Code), and a hand edit of the policy that now blocks.
edit_json "$(agent_config codex)" 'del d["hooks"]["PreToolUse"]'
echo '{"version": 1, "hooks": {"beforeShellExecution": [{"command": "./mine.sh"}]}}' >"$(agent_config cursor)"
edit_json "$(agent_config gemini-cli)" 'd["hooksConfig"] = {"disabled": ["helmlock"]}'
edit_json "$(agent_config claude-code)" 'd["hooks"]["PreToolUse"].append({"matcher": "Bash", "hooks": [{"type": "command", "command": "./audit.sh"}]})'
printf '[decisions]\n"secret-read.ssh" = "block"\n' >"$D/rules.toml"

hl doctor
expect_rc 1
expect_contains "$out" "[FAIL] Codex CLI: helmlock's hook is missing for PreToolUse"
expect_contains "$out" "[FAIL] Cursor: helmlock's hooks were removed"
expect_contains "$out" "[FAIL] Gemini CLI: hooks are switched off"
expect_contains "$out" "[warn] Claude Code: hook entries differ"
expect_contains "$out" "doctor --fix"
expect_contains "$out" "[ok  ] Copilot CLI: hooks intact"

hl doctor --fix
expect_rc 0
expect_contains "$out" "--fix: reinstalling helmlock's hooks for Claude Code, Codex CLI, Cursor"
expect_not_contains "$out" "Gemini CLI: add"
# Fixed as install would write it, for the current policy (fail closed).
[[ "$(hook_field codex PreToolUse onFailure)" == block ]] || fail "--fix didn't restore codex PreToolUse fail-closed"
[[ "$(hook_field claude-code PreToolUse onFailure)" == block ]] || fail "--fix didn't update claude PreToolUse"
[[ "$(hook_field cursor beforeShellExecution failClosed)" == true ]] || fail "--fix didn't restore cursor hooks"
grep -q './mine.sh' "$(agent_config cursor)" || fail "--fix dropped the user's cursor hook"
grep -q './audit.sh' "$(agent_config claude-code)" || fail "--fix dropped the user's claude hook"
# The user's own switch stays: helmlock never changes it.
grep -q '"disabled"' "$(agent_config gemini-cli)" || fail "--fix removed Gemini's disabled setting"
hook_shell codex "$CMD_BLOCK"
expect_verdict codex block "after doctor --fix"
hook_shell cursor "$CMD_BLOCK"
expect_verdict cursor block "after doctor --fix"

hl doctor
expect_rc 1
expect_contains "$out" "[ok  ] Codex CLI: hooks intact"
expect_contains "$out" "[ok  ] Cursor: hooks intact"
expect_contains "$out" "[ok  ] Claude Code: hooks intact"
expect_contains "$out" "[FAIL] Gemini CLI: hooks are switched off"

edit_json "$(agent_config gemini-cli)" 'del d["hooksConfig"]'
hl doctor
expect_rc 0

# A config that isn't valid JSON: reported, and --fix leaves it alone.
echo '{ broken' >"$(agent_config copilot-cli)"
hl doctor --fix
expect_contains "$out" "Copilot CLI:"
[[ "$(cat "$(agent_config copilot-cli)")" == '{ broken' ]] || fail "--fix rewrote an invalid config"

# A hook pointing at another binary is stale; --fix points it here.
echo '{}' >"$(agent_config copilot-cli)"
hl install --agent copilot-cli
edit_json "$(agent_config codex)" 'h = d["hooks"]["PostToolUse"][0]["hooks"][0]; h["command"] = h["command"].replace(h["command"].split("\"")[1], "/opt/old/helmlock")'
hl doctor
expect_contains "$out" "Codex CLI: hook entries differ"
hl doctor --fix
expect_rc 0
expect_not_contains "$(hook_cmd codex PostToolUse)" "/opt/old/helmlock"
hl doctor
expect_rc 0

e2e_done
