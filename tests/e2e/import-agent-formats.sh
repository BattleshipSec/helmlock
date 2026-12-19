#!/usr/bin/env bash
# Every agent helmlock records (docs/agents.md), each from a synthetic
# session in its real on-disk format and location: Claude Code, Codex CLI,
# Gemini CLI (JSONL and legacy JSON), Cursor CLI, Cursor IDE (state.vscdb)
# and Copilot CLI (its hook payloads). One `helmlock import` finds them
# all; the CLI and the REST API then show each session with its events.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/import.sh"
e2e_setup

# Codex names sessions by the UUID at the end of the file name; build one.
cx_uuid="$(printf '%08x-%04x-%04x-%04x-%012x' 3735928559 1 16384 32768 42)"
imp_claude sess-import-cc
imp_codex "$cx_uuid"
imp_gemini sess-import-gm
imp_gemini_legacy sess-import-gl
imp_cursor sess-import-cu
imp_cursor_ide sess-import-ci
imp_copilot sess-import-co
[[ -s "$E2E_TMP/hook.err" ]] && fail "hook wrote to stderr: $(cat "$E2E_TMP/hook.err")"

hl import
expect_rc 0
expect_contains "$out" "7 sessions"
expect_not_contains "$out" "malformed"

# Expected (session id, agent) for every agent.
gm_id="session-2026-03-03T10-00-sess-import-gm"
gl_id="session-2026-03-03T09-00-sess-import-gl"
declare -A want=(
    [sess-import-cc]=claude-code
    ["$cx_uuid"]=codex
    ["$gm_id"]=gemini-cli
    ["$gl_id"]=gemini-cli
    [sess-import-cu]=cursor
    [sess-import-ci]=cursor
    [sess-import-co]=copilot-cli
)

# CLI search finds each agent's session. (Snippets can cut the match short,
# so check the session line, not the snippet.)
declare -A marker_session=(
    [marker-cc-out]=sess-import-cc [marker-cx-out]="$cx_uuid"
    [marker-gm-out]="session-2026-03-03T10-00-sess-import-gm" [marker-gl-out]="session-2026-03-03T09-00-sess-import-gl"
    [marker-cu-reply]=sess-import-cu [marker-ci-reply]=sess-import-ci [marker-co-out]=sess-import-co
)
for m in "${!marker_session[@]}"; do
    hl search "$m"
    expect_rc 0
    expect_contains "$out" "session ${marker_session[$m]}"
done
hl search "kind:shell marker-cx-cmd"
expect_contains "$out" "session $cx_uuid"
expect_contains "$out" "1 result"

imp_up --no-otlp || {
    e2e_done
    exit 1
}

sessions="$(api /api/v1/sessions)"
for sid in "${!want[@]}"; do
    agent="$(jq -r --arg s "$sid" '.sessions[] | select(.id == $s) | .agent' <<<"$sessions")"
    [[ "$agent" == "${want[$sid]}" ]] || fail "session $sid: agent '$agent', want ${want[$sid]}"
    [[ "$(api_code "/api/v1/sessions/$sid")" == 200 ]] || fail "GET session $sid isn't 200"
done
[[ "$(jq '.sessions | length' <<<"$sessions")" == 7 ]] || fail "want 7 sessions: $sessions"

# kinds SID: the event kinds in display order, space-separated.
kinds() { imp_events "$1" | jq -r '[.[].kind] | join(" ")'; }
expect_kinds() {
    local got
    got="$(kinds "$1")"
    [[ "$got" == "$2" ]] || fail "$1: kinds '$got', want '$2'"
}
expect_kinds sess-import-cc "user_prompt shell_command tool_result assistant_message"
expect_kinds "$cx_uuid" "user_prompt thinking shell_command tool_result assistant_message"
expect_kinds "$gm_id" "user_prompt assistant_message shell_command tool_result"
expect_kinds "$gl_id" "user_prompt assistant_message web_fetch tool_result"
expect_kinds sess-import-cu "user_prompt assistant_message shell_command"
expect_kinds sess-import-ci "user_prompt thinking assistant_message shell_command tool_result"
expect_kinds sess-import-co "user_prompt shell_command tool_result"

# A tool call and its result share tool_use_id, and the result's parent is
# the call (docs/api.md), for every agent that records results.
for sid in sess-import-cc "$cx_uuid" "$gm_id" "$gl_id" sess-import-ci sess-import-co; do
    ev="$(imp_events "$sid")"
    linked="$(jq -r '(map(select(.kind != "tool_result" and .tool_use_id != null)) | first) as $c
        | map(select(.kind == "tool_result")) | first
        | (.tool_use_id == $c.tool_use_id and .parent_id == $c.id and .tool_use_id != null)' <<<"$ev")"
    [[ "$linked" == true ]] || fail "$sid: tool result isn't linked to its call: $ev"
done

# Agent-specific details the docs promise.
cx="$(imp_events "$cx_uuid")"
[[ "$(jq '[.[] | select(.kind == "tool_result")][0].exit_code' <<<"$cx")" == 3 ]] \
    || fail "codex: reported exit code missing: $cx"
expect_not_contains "$cx" "injected-env-context" # injected context isn't a prompt
[[ "$(jq -r '[.[] | select(.kind == "shell_command")][0].input.command' <<<"$cx")" == "echo marker-cx-cmd "* ]] \
    || fail "codex: bash -lc script not unwrapped: $cx"
gm="$(imp_events "$gm_id")"
[[ "$(jq '[.[] | select(.kind == "tool_result")] | length' <<<"$gm")" == 1 ]] \
    || fail "gemini: the rewritten message didn't merge into one result: $gm"
expect_contains "$gm" "marker-gm-out"
expect_contains "$(api "/api/v1/sessions/$gm_id")" "gemini-2.5-pro"
cu="$(imp_events sess-import-cu)"
[[ "$(jq '[.[] | select(.kind == "user_prompt")][0].text' <<<"$cu")" == *"Cursor prompt marker-cu"* ]] \
    || fail "cursor: prompt text: $cu"
expect_not_contains "$(jq -c '[.[] | select(.kind == "user_prompt")][0].text' <<<"$cu")" "user_query"
ci_session="$(api /api/v1/sessions/sess-import-ci)"
[[ "$(jq -r .title <<<"$ci_session")" == "Cursor IDE chat marker-ci-title" ]] || fail "cursor ide: title: $ci_session"
[[ "$(jq -r .project_path <<<"$ci_session")" == /tmp/demo ]] || fail "cursor ide: project: $ci_session"
co="$(imp_events sess-import-co)"
[[ "$(jq -c '[.[].sources[]] | unique' <<<"$co")" == '["hook"]' ]] || fail "copilot: sources: $co"
cc_session="$(api /api/v1/sessions/sess-import-cc)"
[[ "$(jq -r .git_branch <<<"$cc_session")" == main ]] || fail "claude: branch: $cc_session"
[[ "$(jq -r '.tokens.input' <<<"$cc_session")" -gt 0 ]] || fail "claude: token usage: $cc_session"

# The API search sees every agent too.
for m in marker-cc-out marker-cx-out marker-gm-out marker-ci-out marker-co-out marker-cu-cmd; do
    [[ "$(api "/api/v1/search?q=$m" | jq '.hits | length')" -ge 1 ]] || fail "API search: no hit for $m"
done

imp_down
hl verify
expect_rc 0
expect_contains "$out" "OK"

e2e_done
