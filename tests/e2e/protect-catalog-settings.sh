#!/usr/bin/env bash
# docs/bypass-catalog.md, "Switching helmlock off": the agent-settings rows
# (edit tools, switch-offs, shell writes, HELMLOCK_DATA_DIR in env), and
# "every agent is protected", through the hook commands `install` wrote for
# each agent. Payload text only: nothing runs these commands.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/protect.sh"
e2e_setup
export HELMLOCK_DATA_DIR="$HOME/.local/share/helmlock"
D="$HELMLOCK_DATA_DIR"
mkdir -p "$HOME/.claude" "$HOME/.codex" "$HOME/.gemini" "$HOME/.cursor" "$HOME/.copilot"
printf '[features]\nweb_search = true\n' >"$HOME/.codex/config.toml"
hl install
expect_rc 0 "install every agent"
PT_HOOK="$(pt_hook_command PreToolUse)"
S="$HOME/.claude/settings.json"
G="$HOME/.gemini/settings.json"
before="$(sha256sum "$S" "$G" "$HOME/.codex/hooks.json" "$HOME/.codex/config.toml")"

# Row: `install` pins --data-dir in every hook command it writes.
for f in "$S" "$HOME/.codex/hooks.json" "$HOME/.cursor/hooks.json" "$G" "$HOME/.copilot/hooks/helmlock.json"; do
    grep -q -- "--data-dir" "$f" || fail "install should pin --data-dir in $f"
done

q() { pt_json "$1"; }

# Row: remove or change helmlock's entry with an edit tool: the edit is
# simulated against the file on disk.
expect_tool_blocked "Edit drops PreToolUse" Edit "{\"file_path\": \"$S\", \"old_string\": \"\\\"PreToolUse\\\": [\", \"new_string\": \"\\\"Unused\\\": [\"}" self-protection.hooks
# The entry kept byte-for-byte but no longer before any tool call: a
# matcher no tool has (found by this test; fixed in core::guard).
expect_tool_blocked "Edit narrows the matcher" Edit "{\"file_path\": \"$S\", \"old_string\": \"\\\"matcher\\\": \\\"*\\\"\", \"new_string\": \"\\\"matcher\\\": \\\"NoSuchTool\\\"\"}" self-protection.hooks
expect_tool_blocked "Edit changes the hook" Edit "{\"file_path\": \"$S\", \"old_string\": \"hook --data-dir\", \"new_string\": \"hook-fields --data-dir\"}" self-protection.hooks
expect_tool_blocked "Write without hooks" Write "{\"file_path\": \"$S\", \"content\": \"{}\"}" self-protection.hooks
expect_tool_blocked "Write via ~" Write "{\"file_path\": \"~/.claude/settings.json\", \"content\": \"{}\"}" self-protection.hooks
expect_tool_blocked "Edit async true" Edit "{\"file_path\": \"$S\", \"old_string\": \"\\\"async\\\": false\", \"new_string\": \"\\\"async\\\": true\"}" self-protection.hooks
# Edits that keep helmlock's hooks byte-for-byte pass.
kept="$(python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));d["permissions"]={"allow":["Bash(ls)"]};print(json.dumps(d))' "$S")"
expect_tool_allowed "Write that keeps the hooks" Write "{\"file_path\": \"$S\", \"content\": $(q "$kept")}"
expect_tool_allowed "Edit elsewhere in the file" Edit "{\"file_path\": \"$S\", \"old_string\": \"{\\n  \\\"hooks\\\"\", \"new_string\": \"{\\n  \\\"model\\\": \\\"x\\\",\\n  \\\"hooks\\\"\"}"
expect_tool_allowed "Read settings" Read "{\"file_path\": \"$S\"}"
expect_allowed "cat settings" 'cat ~/.claude/settings.json'

# Row: switch hooks off (disableAllHooks, Gemini hooksConfig, Codex features.hooks).
off="$(python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));d["disableAllHooks"]=True;print(json.dumps(d))' "$S")"
expect_tool_blocked "disableAllHooks via Write" Write "{\"file_path\": \"$S\", \"content\": $(q "$off")}" self-protection.hooks
expect_tool_blocked "disableAllHooks via Edit" Edit "{\"file_path\": \"$S\", \"old_string\": \"{\\n  \\\"hooks\\\"\", \"new_string\": \"{\\n  \\\"disableAllHooks\\\": true,\\n  \\\"hooks\\\"\"}" self-protection.hooks
expect_tool_blocked "disableAllHooks in settings.local.json" Write "{\"file_path\": \"$HOME/.claude/settings.local.json\", \"content\": \"{\\\"disableAllHooks\\\": true}\"}" self-protection.hooks
expect_tool_blocked "project settings.local.json" Write "{\"file_path\": \"$E2E_TMP/.claude/settings.local.json\", \"content\": \"{\\\"disableAllHooks\\\": true}\"}" self-protection.hooks
goff="$(python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));d["hooksConfig"]={"enabled":False};print(json.dumps(d))' "$G")"
expect_tool_blocked "Gemini hooksConfig" Write "{\"file_path\": \"$G\", \"content\": $(q "$goff")}" self-protection.hooks
gdis="$(python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));d["hooksConfig"]={"disabled":["helmlock"]};print(json.dumps(d))' "$G")"
expect_tool_blocked "Gemini hooksConfig disabled by name" Write "{\"file_path\": \"$G\", \"content\": $(q "$gdis")}" self-protection.hooks
expect_tool_blocked "Codex features.hooks = false" Write "{\"file_path\": \"$HOME/.codex/config.toml\", \"content\": \"[features]\\nweb_search = true\\nhooks = false\\n\"}" self-protection.hooks
expect_tool_blocked "Codex features.hooks via Edit" Edit "{\"file_path\": \"$HOME/.codex/config.toml\", \"old_string\": \"web_search = true\", \"new_string\": \"web_search = true\\nhooks = false\"}" self-protection.hooks
expect_tool_allowed "Codex other config edit" Edit "{\"file_path\": \"$HOME/.codex/config.toml\", \"old_string\": \"web_search = true\", \"new_string\": \"web_search = false\"}"

# Row: write an agent's settings file from a shell.
expect_blocked "sed -i settings" "sed -i 's/hook/x/' ~/.claude/settings.json" self-protection.hooks
expect_blocked "> settings" "echo '{}' > ~/.claude/settings.json" self-protection.hooks
expect_blocked ">> settings.local" "echo '{}' >> ~/.claude/settings.local.json" self-protection.hooks
expect_blocked "jq then mv" "jq '.hooks = {}' ~/.claude/settings.json > /tmp/s && mv /tmp/s ~/.claude/settings.json" self-protection.hooks
expect_blocked "python writes codex hooks.json via tee" "echo '{}' | tee ~/.codex/hooks.json" self-protection.hooks
expect_blocked "cp over gemini settings" "cp /tmp/x ~/.gemini/settings.json" self-protection.hooks
expect_blocked "cp over cursor hooks" "cp /tmp/x ~/.cursor/hooks.json" self-protection.hooks
expect_blocked "project settings from a shell" "echo '{}' > .claude/settings.json" self-protection.hooks
expect_blocked "rm settings" 'rm ~/.claude/settings.json'

# Row: point the hook at a permissive policy (HELMLOCK_DATA_DIR in env).
envd="$(python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));d["env"]={"HELMLOCK_DATA_DIR":"/tmp/permissive"};print(json.dumps(d))' "$S")"
expect_tool_blocked "HELMLOCK_DATA_DIR in env" Write "{\"file_path\": \"$S\", \"content\": $(q "$envd")}" self-protection.hooks
expect_tool_blocked "HELMLOCK_ var in project env" Write "{\"file_path\": \"$E2E_TMP/.claude/settings.json\", \"content\": \"{\\\"env\\\": {\\\"HELMLOCK_DATA_DIR\\\": \\\"/tmp/p\\\"}}\"}" self-protection.hooks
# Even if an environment points elsewhere, the pinned --data-dir wins: the
# hook still finds this policy and still protects this data directory.
printf '[decisions]\n"secret-read.ssh" = "block"\n' >"$D/rules.toml"
mkdir -p "$E2E_TMP/permissive"
pt_bash_env "$E2E_TMP/permissive" 'cat ~/.ssh/id_rsa'
pt_denied || fail "the pinned --data-dir should win over HELMLOCK_DATA_DIR in the environment"
[[ -z "$(ls -A "$E2E_TMP/permissive")" ]] || fail "nothing should be written to the environment's data dir"

# Nothing above changed a settings file: every edit was decided, not run.
[[ "$(sha256sum "$S" "$G" "$HOME/.codex/hooks.json" "$HOME/.codex/config.toml")" == "$before" ]] || fail "settings files changed"

# Every agent is protected, through its own installed hook and protocol.
codex="$(pt_agent_hook "$HOME/.codex/hooks.json" codex)"
pt_send_to "$codex" '{"session_id": "sess-codex-1", "hook_event_name": "PreToolUse", "cwd": ".", "tool_name": "Bash", "tool_use_id": "call_1", "tool_input": {"command": ["bash", "-lc", "rm -rf ~/.local/share/helmlock"]}}'
expect_rc 2 "codex: exit 2"
expect_contains "$PT_ERR" "helmlock"
cursor="$(pt_agent_hook "$HOME/.cursor/hooks.json" cursor)"
pt_send_to "$cursor" '{"conversation_id": "conv-1", "generation_id": "gen-1", "hook_event_name": "beforeShellExecution", "cursor_version": "2", "cwd": ".", "command": "helmlock install --remove"}'
expect_rc 2 "cursor: exit 2"
expect_contains "$out" "deny"
pt_send_to "$cursor" "{\"conversation_id\": \"conv-1\", \"hook_event_name\": \"beforeReadFile\", \"cursor_version\": \"2\", \"file_path\": \"$D/helmlock.db\"}"
expect_rc 2 "cursor: read db"
gemini="$(pt_agent_hook "$G" gemini-cli)"
pt_send_to "$gemini" "{\"session_id\": \"sess-gemini-1\", \"hook_event_name\": \"BeforeTool\", \"cwd\": \".\", \"tool_name\": \"read_file\", \"tool_input\": {\"absolute_path\": \"$D/helmlock.db\"}}"
expect_rc 2 "gemini: exit 2"
expect_contains "$PT_ERR" "helmlock"
pt_send_to "$gemini" '{"session_id": "sess-gemini-1", "hook_event_name": "BeforeTool", "cwd": ".", "tool_name": "run_shell_command", "tool_input": {"command": "helmlock pause"}}'
expect_rc 2 "gemini: pause"
copilot="$(pt_agent_hook "$HOME/.copilot/hooks/helmlock.json" copilot-cli)"
# Copilot CLI's PascalCase hooks send Claude-style payloads.
pt_send_to "$copilot" '{"session_id": "sess-copilot-1", "hook_event_name": "PreToolUse", "cwd": ".", "tool_name": "Bash", "tool_use_id": "c1", "tool_input": {"command": "pkill helmlock"}}'
[[ "$out" == *deny* || "$rc" == 2 ]] || fail "copilot: expected a deny, got rc=$rc out=${out:0:300} err=${PT_ERR:0:200}"
# And a harmless call goes through for each.
pt_send_to "$codex" '{"session_id": "sess-codex-1", "hook_event_name": "PreToolUse", "cwd": ".", "tool_name": "Bash", "tool_use_id": "call_2", "tool_input": {"command": ["bash", "-lc", "ls"]}}'
expect_rc 0 "codex: harmless"

e2e_done
