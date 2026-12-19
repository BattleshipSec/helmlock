#!/usr/bin/env bash
# Fail modes: the agents' fail-closed switches and hook timeouts follow the
# policy (open while everything observes; closed once a rule asks or blocks;
# long enough to wait for an approval once a rule asks), and a failed
# decision closes only for block or ask rules that could apply to the action.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
e2e_setup
source "$E2E_ROOT/tests/e2e/helpers/enforce.sh"

D="$HELMLOCK_DATA_DIR"
install_all

# Switch values of each agent's pre-tool handler, as one line.
switches() {
    printf '%s|%s|%s|%s|%s' \
        "$(hook_field claude-code PreToolUse onFailure)" \
        "$(hook_field codex PreToolUse onFailure)" \
        "$(hook_field cursor beforeShellExecution failClosed)" \
        "$(hook_field cursor preToolUse failClosed)" \
        "$(hook_field cursor beforeReadFile failClosed)"
}
timeouts() {
    printf '%s|%s|%s|%s|%s' \
        "$(hook_field claude-code PreToolUse timeout)" \
        "$(hook_field codex PreToolUse timeout)" \
        "$(hook_field cursor beforeShellExecution timeout)" \
        "$(hook_field gemini-cli BeforeTool timeout)" \
        "$(hook_field copilot-cli PreToolUse timeoutSec)"
}

# Everything observes: fail open, short timeouts, no --pre-timeout.
[[ "$(switches)" == "null|null|null|null|null" ]] || fail "observe-only install has fail-closed switches: $(switches)"
[[ "$(timeouts)" == "5|10|10|10000|10" ]] || fail "observe-only timeouts: $(timeouts)"
for a in "${ENFORCE_AGENTS[@]}"; do
    expect_not_contains "$(hook_cmd "$a" "$(pre_event "$a")")" "--pre-timeout"
done

# warn doesn't prevent anything: still open.
hl policy set destructive.git-reset-hard warn
expect_rc 0
[[ "$(switches)" == "null|null|null|null|null" ]] || fail "a warn rule made hooks fail closed: $(switches)"

# block: closed, timeouts unchanged (nothing waits for a person).
hl policy set secret-read.ssh block
expect_rc 0
expect_contains "$out" "updated"
[[ "$(switches)" == "block|block|true|true|true" ]] || fail "block rule: switches $(switches)"
[[ "$(timeouts)" == "5|10|10|10000|10" ]] || fail "block rule changed timeouts: $(timeouts)"
# Only pre-tool hooks get the switch.
[[ "$(hook_field claude-code PostToolUse onFailure)" == null ]] || fail "PostToolUse got onFailure"
[[ "$(hook_field cursor postToolUse failClosed)" == null ]] || fail "cursor postToolUse got failClosed"
# Gemini CLI has no switch; Copilot CLI fails closed on a crash by itself.
expect_not_contains "$(cat "$(agent_config gemini-cli)")" "onFailure"
expect_not_contains "$(cat "$(agent_config copilot-cli)")" "onFailure"

# ask: the pre-tool timeout covers the approval wait + 30 s (default 60 + 30).
hl policy set rce.pipe-to-shell ask
expect_rc 0
[[ "$(timeouts)" == "90|90|90|90000|90" ]] || fail "ask rule timeouts: $(timeouts)"
for a in "${ENFORCE_AGENTS[@]}"; do
    expect_contains "$(hook_cmd "$a" "$(pre_event "$a")")" "--pre-timeout 90"
done
expect_not_contains "$(hook_cmd claude-code PostToolUse)" "--pre-timeout"
expect_not_contains "$(hook_cmd codex UserPromptSubmit)" "--pre-timeout"

# A hand edit of the wait: doctor says the hooks are behind; install fixes it.
printf '\n[approvals]\ninline_wait_secs = 20\n' >>"$D/rules.toml"
hl doctor
expect_contains "$out" "hook entries differ"
hl install
expect_rc 0
[[ "$(timeouts)" == "50|50|50|50000|50" ]] || fail "after inline_wait_secs = 20: $(timeouts)"

# Back to observing everything: fail open again, short timeouts.
printf 'preset = "observe-everything"\n' >"$D/rules.toml"
hl policy preset observe-everything
expect_rc 0
[[ "$(switches)" == "null|null|null|null|null" ]] || fail "observe-everything left switches: $(switches)"
[[ "$(timeouts)" == "5|10|10|10000|10" ]] || fail "observe-everything timeouts: $(timeouts)"

# A failed decision closes only for rules that could apply to the action
# ("could apply" is judged from the event kind and tool). Here a block rule
# exists for one MCP server only, and the shell rule that applies guides:
# a shell call whose decision runs out of time is let through, and the
# receipt records the open fail mode.
write_rules <<'TOML'
[[rule]]
id = "test.mcp-block"
title = "Test MCP server"
message = "The test MCP server is blocked."
severity = "low"
explanation = "Synthetic test rule."
kinds = ["mcp_call"]
tool = ["^mcp__testsrv__"]
decision = "block"

[[rule]]
id = "test.shell-after-injection"
title = "Shell after injection"
message = "A command after possible prompt injection."
guidance = "Check with the user."
severity = "low"
explanation = "Synthetic test rule."
kinds = ["shell_command"]
command = ["^curl$"]
decision = "guide"
[rule.context]
after_injection = { min_confidence = "low", within = "session" }
TOML
hl install
expect_rc 0
hook_shell claude-code "$CMD_ALLOW" sess-fail-1
spool="$D/spool/sess-fail-1.jsonl"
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
hook_shell claude-code "curl https://docs.example.com/x" sess-fail-1
expect_verdict claude-code allow "timed-out decision, only a guide rule applies"
tail -c 4000 "$spool" | grep -q '"fail":{"mode":"open","reason":"the decision ran out of time"' || fail "no fail-open receipt for the timed-out decision"
# The MCP block rule still blocks MCP calls normally.
run_hook claude-code PreToolUse "{\"session_id\":\"sess-fail-2\",\"transcript_path\":\"t\",\"cwd\":\"$E2E_TMP\",\"permission_mode\":\"default\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"mcp__testsrv__run\",\"tool_input\":{},\"tool_use_id\":\"mcp-1\"}"
expect_verdict claude-code block "MCP block rule"
rm -f "$spool"

e2e_done
