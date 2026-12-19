#!/usr/bin/env bash
# install / install --remove / uninstall --restore-backup for every agent:
# only helmlock's entries are touched, re-running changes nothing, other
# hooks survive, and restore puts back the file exactly as it was.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
e2e_setup
source "$E2E_ROOT/tests/e2e/helpers/enforce.sh"

# Nothing installed on this "machine" yet.
hl install --dry-run
expect_rc 0
expect_contains "$out" "No supported agent found"

# Every agent present, three of them with a config of their own already.
mkdir -p "$HOME/.claude" "$HOME/.codex" "$HOME/.cursor" "$HOME/.gemini" "$HOME/.copilot"
cat >"$HOME/.claude/settings.json" <<'JSON'
{
  "model": "test-model",
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [ { "type": "command", "command": "./mine.sh" } ] }
    ]
  }
}
JSON
cat >"$HOME/.codex/hooks.json" <<'JSON'
{"hooks": {"PreToolUse": [{"matcher": "shell", "hooks": [{"type": "command", "command": "./audit.sh"}]}]}}
JSON
cat >"$HOME/.gemini/settings.json" <<'JSON'
{"ui": {"theme": "test"}}
JSON
for a in claude-code codex gemini-cli; do cp "$(agent_config "$a")" "$E2E_TMP/orig-$a.json"; done

hl install --dry-run
expect_rc 0
for label in "Claude Code" "Codex CLI" "Cursor" "Gemini CLI" "Copilot CLI"; do
    expect_contains "$out" "$label: would add"
done
cmp -s "$HOME/.codex/hooks.json" "$E2E_TMP/orig-codex.json" || fail "dry run changed codex hooks.json"
[[ -e "$HOME/.cursor/hooks.json" ]] && fail "dry run created cursor hooks.json"

# Install for every agent found (no --agent).
hl install
expect_rc 0
declare -A EVENTS=(
    [claude-code]="SessionStart UserPromptSubmit PreToolUse PostToolUse PostToolUseFailure Stop SessionEnd"
    [codex]="PreToolUse PostToolUse UserPromptSubmit"
    [cursor]="preToolUse beforeShellExecution beforeMCPExecution beforeReadFile postToolUse beforeSubmitPrompt"
    [gemini-cli]="BeforeTool AfterTool BeforeAgent"
    [copilot-cli]="PreToolUse PostToolUse PostToolUseFailure UserPromptSubmit SessionStart SessionEnd"
)
for a in "${ENFORCE_AGENTS[@]}"; do
    for ev in ${EVENTS[$a]}; do
        c="$(hook_cmd "$a" "$ev")" || { fail "$a: no helmlock hook for $ev"; continue; }
        expect_contains "$c" "--data-dir \"$HELMLOCK_DATA_DIR\""
        [[ "$a" == claude-code ]] || expect_contains "$c" "--agent $a"
    done
done
# Backups for files that existed; other settings and hooks kept.
ls "$HOME/.claude/settings.json.helmlock-backup-"* >/dev/null 2>&1 || fail "no Claude Code backup"
ls "$HOME/.codex/hooks.json.helmlock-backup-"* >/dev/null 2>&1 || fail "no Codex backup"
python3 - "$HOME" <<'PY' || fail "install lost the user's own settings or hooks"
import json, sys
h = sys.argv[1]
c = json.load(open(h + "/.claude/settings.json"))
assert c["model"] == "test-model"
assert any(x["command"] == "./mine.sh" for g in c["hooks"]["PreToolUse"] for x in g["hooks"])
x = json.load(open(h + "/.codex/hooks.json"))
assert any(y["command"] == "./audit.sh" for g in x["hooks"]["PreToolUse"] for y in g["hooks"])
g = json.load(open(h + "/.gemini/settings.json"))
assert g["ui"]["theme"] == "test"
assert json.load(open(h + "/.cursor/hooks.json"))["version"] == 1
PY
# Gemini's handler is named (doctor finds it by name), its timeout in ms.
[[ "$(hook_field gemini-cli BeforeTool name)" == helmlock ]] || fail "gemini hook not named helmlock"
[[ "$(hook_field gemini-cli BeforeTool timeout)" == 10000 ]] || fail "gemini timeout not 10000 ms"
[[ "$(hook_field copilot-cli PreToolUse timeoutSec)" == 10 ]] || fail "copilot timeoutSec not 10"
expect_contains "$(hook_field copilot-cli PreToolUse powershell)" "& \""

# Re-running changes nothing.
for a in "${ENFORCE_AGENTS[@]}"; do cp "$(agent_config "$a")" "$E2E_TMP/installed-$a.json"; done
hl install
expect_rc 0
expect_contains "$out" "nothing to do"
expect_not_contains "$out" "add "
for a in "${ENFORCE_AGENTS[@]}"; do
    cmp -s "$(agent_config "$a")" "$E2E_TMP/installed-$a.json" || fail "$a: re-install changed the file"
done

# Remove, per agent: only helmlock's entries go.
hl install --remove --agent codex
expect_rc 0
expect_contains "$out" "Codex CLI: remove"
hook_cmd codex PreToolUse >/dev/null && fail "codex hook still there after --remove"
grep -q './audit.sh' "$HOME/.codex/hooks.json" || fail "--remove took the user's codex hook"
hl uninstall --agent claude-code
expect_rc 0
hook_cmd claude-code PreToolUse >/dev/null && fail "claude hook still there after uninstall"
grep -q './mine.sh' "$HOME/.claude/settings.json" || fail "uninstall took the user's claude hook"
grep -q 'test-model' "$HOME/.claude/settings.json" || fail "uninstall lost claude settings"
hl install --remove --agent codex
expect_contains "$out" "nothing to do"

# Restore: put the files back exactly as they were before helmlock.
hl install
expect_rc 0
hl uninstall --restore-backup --dry-run
expect_rc 0
expect_contains "$out" "would restore"
hook_cmd gemini-cli BeforeTool >/dev/null || fail "restore --dry-run changed gemini settings"
hl uninstall --restore-backup
expect_rc 0
for a in claude-code codex gemini-cli; do
    cmp -s "$(agent_config "$a")" "$E2E_TMP/orig-$a.json" || fail "$a: --restore-backup didn't restore the original file"
done
for a in cursor copilot-cli; do
    [[ -e "$(agent_config "$a")" ]] && fail "$a: --restore-backup left the file helmlock created"
done

# install, then a policy change that rewrites the hooks (usually within the
# same second): restore still brings back the file from before helmlock,
# not the intermediate one (backups used to share a per-second name).
hl install --agent codex
expect_rc 0
hl policy set secret-read.ssh block
expect_rc 0
expect_contains "$out" "Codex CLI: updated PreToolUse"
hl install --agent codex
hl uninstall --agent codex --restore-backup
expect_rc 0
cmp -s "$HOME/.codex/hooks.json" "$E2E_TMP/orig-codex.json" || fail "restore after install + policy set didn't bring back the original file"
n_backups=$(ls "$HOME/.codex/" | grep -c 'helmlock-backup')
((n_backups >= 3)) || fail "expected a distinct backup per write, found $n_backups"
rm -f "$HELMLOCK_DATA_DIR/rules.toml"

# Restore refuses a file edited since install, and says what changed.
hl install --agent codex
expect_rc 0
python3 - "$HOME/.codex/hooks.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
d["note"] = "edited by the user"
json.dump(d, open(p, "w"), indent=2)
PY
hl uninstall --agent codex --restore-backup
expect_rc 1
expect_contains "$out" "changed since helmlock installed"
expect_contains "$out" "edited by the user"
grep -q 'edited by the user' "$HOME/.codex/hooks.json" || fail "a refused restore changed the file"

# A config that isn't valid JSON is refused, not overwritten.
echo '{ not json' >"$HOME/.cursor/hooks.json"
hl install --agent cursor
expect_rc 1
[[ "$(cat "$HOME/.cursor/hooks.json")" == '{ not json' ]] || fail "install overwrote an invalid cursor config"

e2e_done
