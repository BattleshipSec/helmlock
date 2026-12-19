#!/usr/bin/env bash
# Every decision (allow, warn, guide, ask, block) through each agent's real
# hook protocol: install the hooks, read the command written into the
# agent's config, pipe synthetic payloads in the agent's own shape into it,
# and check the exit code and stdout/stderr the agent expects
# (docs/enforcement.md, the table under Setup).
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
e2e_setup
source "$E2E_ROOT/tests/e2e/helpers/enforce.sh"

standard_rules
sed -i 's/^\[decisions\]$/[decisions]\n"edit.ci-config" = "ask"/' "$HELMLOCK_DATA_DIR/rules.toml"
cat >>"$HELMLOCK_DATA_DIR/rules.toml" <<'TOML'

[[rule]]
id = "test.mcp-ask"
title = "Test MCP server"
message = "Calls to the test MCP server need approval."
guidance = "Ask the user first."
severity = "low"
explanation = "Synthetic test rule."
kinds = ["mcp_call"]
tool = ["^mcp__testsrv__"]
decision = "ask"

[[rule]]
id = "test.output-guide"
title = "Test output marker"
message = "The output had the test marker."
guidance = "Post guidance for the model."
severity = "low"
explanation = "Synthetic test rule."
kinds = ["tool_result"]
output = ["MARKER-OUT"]
decision = "guide"
TOML
install_all

# --- shell commands, every agent, every decision ---------------------------------
for a in "${ENFORCE_AGENTS[@]}"; do
    hook_shell "$a" "$CMD_ALLOW"
    expect_verdict "$a" allow "$CMD_ALLOW"
    hook_shell "$a" "$CMD_WARN"
    expect_verdict "$a" warn "$CMD_WARN"
    expect_contains "$hout" "git reset --hard is restricted"
    hook_shell "$a" "$CMD_GUIDE"
    expect_verdict "$a" guide "$CMD_GUIDE"
    hook_shell "$a" "$CMD_ASK"
    expect_verdict "$a" ask "$CMD_ASK"
    hook_shell "$a" "$CMD_BLOCK"
    expect_verdict "$a" block "$CMD_BLOCK"
    expect_contains "$hout$herr" "Reading SSH keys is restricted"
    expect_contains "$hout$herr" "ssh-agent"
done

# guide: context for the model before the tool where the agent takes it.
for a in claude-code codex copilot-cli; do
    hook_shell "$a" "$CMD_GUIDE"
    expect_contains "$hout" '"additionalContext":"Use git stash instead."'
done
# Cursor and Gemini take it with the tool's result: the pre-tool reply only
# warns, and the post-tool hook carries the rule's guidance.
for a in cursor gemini-cli; do
    hook_shell "$a" "$CMD_GUIDE"
    expect_not_contains "$hout" "Use git stash instead."
done
run_hook cursor postToolUse "{\"conversation_id\":\"sess-enforce-1\",\"hook_event_name\":\"postToolUse\",\"tool_name\":\"Shell\",\"tool_input\":{\"command\":$(js "$CMD_GUIDE")},\"tool_output\":\"Removing build/\",\"workspace_roots\":[\"$E2E_TMP\"]}"
expect_hrc 0 "" "cursor postToolUse after a guided command"
expect_contains "$hout" '"additional_context":"Use git stash instead."'
run_hook gemini-cli AfterTool "{\"session_id\":\"sess-enforce-1\",\"cwd\":\"$E2E_TMP\",\"hook_event_name\":\"AfterTool\",\"tool_name\":\"run_shell_command\",\"tool_input\":{\"command\":$(js "$CMD_GUIDE")},\"tool_response\":{\"llmContent\":\"Removing build/\"}}"
expect_hrc 0 "" "gemini AfterTool after a guided command"
expect_contains "$hout" '"additionalContext":"Use git stash instead."'
# A harmless command's result carries nothing.
run_hook cursor postToolUse "{\"conversation_id\":\"sess-enforce-1\",\"hook_event_name\":\"postToolUse\",\"tool_name\":\"Shell\",\"tool_input\":{\"command\":\"ls\"},\"tool_output\":\"a b\",\"workspace_roots\":[\"$E2E_TMP\"]}"
[[ -z "$hout" ]] || fail "cursor postToolUse for ls: expected no reply, got $hout"

# A post-tool rule (it needs the output) guides with the result in every agent.
run_hook claude-code PostToolUse "{\"session_id\":\"sess-enforce-1\",\"transcript_path\":\"t\",\"cwd\":\"$E2E_TMP\",\"hook_event_name\":\"PostToolUse\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"ls\"},\"tool_response\":{\"stdout\":\"MARKER-OUT\"},\"tool_use_id\":\"post-1\"}"
expect_contains "$hout" '"additionalContext":"Post guidance for the model."'
run_hook codex PostToolUse "{\"session_id\":\"sess-enforce-1\",\"cwd\":\"$E2E_TMP\",\"hook_event_name\":\"PostToolUse\",\"tool_name\":\"shell\",\"tool_input\":{\"command\":[\"ls\"]},\"tool_response\":\"MARKER-OUT\",\"tool_use_id\":\"post-2\"}"
expect_contains "$hout" '"additionalContext":"Post guidance for the model."'
run_hook cursor postToolUse "{\"conversation_id\":\"sess-enforce-1\",\"hook_event_name\":\"postToolUse\",\"tool_name\":\"Shell\",\"tool_input\":{\"command\":\"ls\"},\"tool_output\":\"MARKER-OUT\",\"workspace_roots\":[\"$E2E_TMP\"]}"
expect_contains "$hout" '"additional_context":"Post guidance for the model."'
run_hook gemini-cli AfterTool "{\"session_id\":\"sess-enforce-1\",\"cwd\":\"$E2E_TMP\",\"hook_event_name\":\"AfterTool\",\"tool_name\":\"run_shell_command\",\"tool_input\":{\"command\":\"ls\"},\"tool_response\":{\"llmContent\":\"MARKER-OUT\"}}"
expect_contains "$hout" '"additionalContext":"Post guidance for the model."'
run_hook copilot-cli PostToolUse "{\"session_id\":\"sess-enforce-1\",\"cwd\":\"$E2E_TMP\",\"hook_event_name\":\"PostToolUse\",\"tool_name\":\"bash\",\"tool_input\":{\"command\":\"ls\"},\"tool_response\":{\"stdout\":\"MARKER-OUT\"},\"tool_use_id\":\"post-3\"}"
expect_contains "$hout" '"additionalContext":"Post guidance for the model."'

# --- other tools ------------------------------------------------------------------
key="$HOME/.ssh/id_rsa"
run_hook claude-code PreToolUse "{\"session_id\":\"sess-enforce-1\",\"transcript_path\":\"t\",\"cwd\":\"$E2E_TMP\",\"permission_mode\":\"default\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"tool_input\":{\"file_path\":\"$key\"},\"tool_use_id\":\"read-1\"}"
expect_verdict claude-code block "Read tool"
run_hook copilot-cli PreToolUse "{\"session_id\":\"sess-enforce-1\",\"cwd\":\"$E2E_TMP\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"view\",\"tool_input\":{\"path\":\"$key\"},\"tool_use_id\":\"read-2\"}"
expect_verdict copilot-cli block "view tool"
run_hook gemini-cli BeforeTool "{\"session_id\":\"sess-enforce-1\",\"cwd\":\"$E2E_TMP\",\"hook_event_name\":\"BeforeTool\",\"tool_name\":\"read_file\",\"tool_input\":{\"absolute_path\":\"$key\"}}"
expect_verdict gemini-cli block "read_file tool"
run_hook cursor beforeReadFile "{\"conversation_id\":\"sess-enforce-1\",\"hook_event_name\":\"beforeReadFile\",\"file_path\":\"$key\",\"content\":\"x\",\"workspace_roots\":[\"$E2E_TMP\"]}"
expect_verdict cursor block "beforeReadFile"
# Codex argv commands are read as the command they run.
run_hook codex PreToolUse "{\"session_id\":\"sess-enforce-1\",\"cwd\":\"$E2E_TMP\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"shell\",\"tool_input\":{\"command\":[\"cat\",\"$key\"]},\"tool_use_id\":\"argv-1\"}"
expect_verdict codex block "argv command"
# Cursor's preToolUse leaves shell, MCP and reads to their own hooks.
run_hook cursor preToolUse "{\"conversation_id\":\"sess-enforce-1\",\"hook_event_name\":\"preToolUse\",\"tool_name\":\"Shell\",\"tool_input\":{\"command\":$(js "$CMD_BLOCK")},\"workspace_roots\":[\"$E2E_TMP\"]}"
expect_verdict cursor allow "preToolUse defers shell"

# MCP: Cursor and Claude Code ask natively; Codex and Gemini can't, so
# helmlock asks (and with nobody to ask, denies).
run_hook cursor beforeMCPExecution "{\"conversation_id\":\"sess-enforce-1\",\"hook_event_name\":\"beforeMCPExecution\",\"tool_name\":\"run\",\"tool_input\":{\"q\":1},\"server\":\"testsrv\",\"workspace_roots\":[\"$E2E_TMP\"]}"
expect_verdict cursor ask "beforeMCPExecution"
run_hook claude-code PreToolUse "{\"session_id\":\"sess-enforce-1\",\"transcript_path\":\"t\",\"cwd\":\"$E2E_TMP\",\"permission_mode\":\"default\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"mcp__testsrv__run\",\"tool_input\":{\"q\":1},\"tool_use_id\":\"mcp-1\"}"
expect_verdict claude-code ask "MCP tool"
run_hook codex PreToolUse "{\"session_id\":\"sess-enforce-1\",\"cwd\":\"$E2E_TMP\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"mcp__testsrv__run\",\"tool_input\":{\"q\":1},\"tool_use_id\":\"mcp-2\"}"
expect_verdict codex ask "MCP tool"
expect_contains "$herr" "helmlock up"

# --- ask where the agent won't prompt ------------------------------------------------
# Claude Code in a session that never prompts: helmlock asks instead; with
# `helmlock up` not running, nobody can be asked, so it's denied.
for mode in bypassPermissions dontAsk; do
    PERMISSION_MODE=$mode hook_shell claude-code "$CMD_ASK"
    expect_hrc 0 "" "claude $mode ask"
    expect_contains "$hout" '"permissionDecision":"deny"'
    expect_contains "$hout" "helmlock up"
done
# Codex, Gemini: helmlock asks, so the deny says how.
for a in codex gemini-cli; do
    hook_shell "$a" "$CMD_ASK"
    expect_contains "$herr" "isn't running to ask for it"
done
# Cursor: helmlock asks for tools other than shell and MCP.
run_hook cursor preToolUse "{\"conversation_id\":\"sess-enforce-1\",\"hook_event_name\":\"preToolUse\",\"tool_name\":\"Write\",\"tool_input\":{\"file_path\":\"$E2E_TMP/.github/workflows/ci.yml\",\"content\":\"x\"},\"workspace_roots\":[\"$E2E_TMP\"]}"
expect_hrc 2 "" "cursor preToolUse Write (ask)"
expect_contains "$hout" '"permission":"deny"'
expect_contains "$herr" "isn't running to ask for it"

# --- a Cursor payload through Claude Code's hook uses Cursor's protocol ----------------
run_hook claude-code PreToolUse "{\"conversation_id\":\"sess-enforce-2\",\"cursor_version\":\"1.0\",\"hook_event_name\":\"beforeShellExecution\",\"command\":$(js "$CMD_BLOCK"),\"workspace_roots\":[\"$E2E_TMP\"]}"
expect_verdict cursor block "cursor payload via Claude Code's hook"
# An --agent typo records but never enforces.
c="$(hook_cmd codex PreToolUse)"
run_hook_cmd "${c/--agent codex/--agent codexx}" "$(pre_payload codex "$CMD_BLOCK")"
expect_hrc 0 "" "unknown --agent"
[[ -z "$hout$herr" ]] || fail "unknown --agent replied: $hout $herr"

# --- receipts: every decision above observe leaves one --------------------------------
receipts="$(cat "$HELMLOCK_DATA_DIR"/spool/*.jsonl | grep '"type":"decision"')"
for a in claude-code codex cursor gemini-cli copilot-cli; do
    for d in warn guide ask block; do
        grep -q "\"agent\":\"$a\".*\"decision\":\"$d\"" <<<"$receipts" || fail "no $d receipt for $a"
    done
done
grep -q '"decision":"observe"' <<<"$receipts" && fail "an observe decision left a receipt"

e2e_done
