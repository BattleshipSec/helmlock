#!/usr/bin/env bash
# The Claude Code hook spool merges with the transcript: `helmlock hook`
# spools prompt and tool payloads, and the transcript's records for the same
# prompt_id / tool_use_id become the same events (sources: hook and
# transcript), whichever arrives first. Non-Claude payloads in the spool
# (Codex hooks) never create sessions of their own.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/import.sh"
e2e_setup

prompt_payload() {
    jq -nc --arg s "$1" --arg p "$2" --arg x "$3" \
        '{session_id:$s,prompt_id:$p,hook_event_name:"UserPromptSubmit",cwd:"/tmp/demo",transcript_path:"t.jsonl",prompt:$x}'
}
tool_payload() { # SID HOOK TOOL_ID COMMAND [OUTPUT]
    jq -nc --arg s "$1" --arg h "$2" --arg id "$3" --arg c "$4" --arg o "${5:-}" \
        '{session_id:$s,hook_event_name:$h,cwd:"/tmp/demo",tool_name:"Bash",tool_use_id:$id,tool_input:{command:$c},duration_ms:42}
         + (if $h == "PostToolUse" then {tool_response:{stdout:$o,stderr:"",interrupted:false}} else {} end)'
}
# transcript SID: prompt, Bash call, result, reply.
transcript() {
    local s="$1" f
    f="$(imp_cc_file "$s")"
    mkdir -p "$(dirname "$f")"
    {
        imp_cc_prompt "$s" "$s-u1" "$s-p1" 2026-03-05T10:00:00.000Z "merge prompt $s"
        imp_cc_bash "$s" "$s-a1" 2026-03-05T10:00:01.000Z "toolu_$s" "echo merge-cmd-$s"
        imp_cc_result "$s" "$s-u2" "$s-p1" 2026-03-05T10:00:02.000Z "toolu_$s" "merge-out-$s"
        imp_cc_text "$s" "$s-a2" 2026-03-05T10:00:03.000Z "merge reply $s"
    } >>"$f"
}
hooks() {
    local s="$1"
    imp_hook claude-code "$(prompt_payload "$s" "$s-p1" "merge prompt $s")"
    imp_hook claude-code "$(tool_payload "$s" PreToolUse "toolu_$s" "echo merge-cmd-$s")"
    imp_hook claude-code "$(tool_payload "$s" PostToolUse "toolu_$s" "echo merge-cmd-$s" "merge-out-$s")"
}
# check_merged SID: one prompt, one call and one result, each from both sources.
check_merged() {
    local s="$1" ev
    ev="$(imp_db "SELECT kind, sources FROM events WHERE session_id = '$s' ORDER BY ts, seq")"
    for k in user_prompt shell_command tool_result; do
        local n
        n="$(grep -c "^$k	" <<<"$ev")"
        [[ "$n" == 1 ]] || fail "$s: $n $k events, want 1: $ev"
        grep -q "^$k	.*hook" <<<"$ev" && grep -q "^$k	.*transcript" <<<"$ev" \
            || fail "$s: $k isn't from both hook and transcript: $ev"
    done
    [[ "$(grep -c "^assistant_message	" <<<"$ev")" == 1 ]] || fail "$s: reply missing: $ev"
}

# 1. Hooks first (live mode): the spool alone gives the session.
hooks sess-import-hook1
[[ -s "$E2E_TMP/hook.err" ]] && fail "hook wrote to stderr: $(cat "$E2E_TMP/hook.err")"
[[ -s "$HELMLOCK_DATA_DIR/spool/sess-import-hook1.jsonl" ]] || fail "no spool file: $(ls -R "$HELMLOCK_DATA_DIR")"
hl import
expect_rc 0
ev="$(imp_db "SELECT kind, sources, duration_ms FROM events WHERE session_id = 'sess-import-hook1' ORDER BY ts, seq")"
expect_contains "$ev" 'user_prompt	["hook"]'
expect_contains "$ev" 'shell_command	["hook"]'
expect_contains "$ev" 'tool_result	["hook"]	42'
[[ "$(imp_db "SELECT agent FROM sessions WHERE id = 'sess-import-hook1'")" == claude-code ]] || fail "hook session agent"

# …then the transcript arrives and merges into the same events.
transcript sess-import-hook1
hl import
expect_rc 0
check_merged sess-import-hook1

# 2. Transcript first, hooks later: same result.
transcript sess-import-hook2
hl import
hooks sess-import-hook2
hl import
check_merged sess-import-hook2

# 3. Both waiting at once (one import).
transcript sess-import-hook3
hooks sess-import-hook3
hl import
check_merged sess-import-hook3

# The API shows the merged call with its result linked.
imp_up --no-otlp || {
    e2e_done
    exit 1
}
for s in sess-import-hook1 sess-import-hook2 sess-import-hook3; do
    ev="$(imp_events "$s")"
    [[ "$(jq '[.[] | select(.kind == "shell_command")] | length' <<<"$ev")" == 1 ]] || fail "$s: API calls: $ev"
    jq -e '(map(select(.kind == "shell_command"))[0]) as $c | map(select(.kind == "tool_result"))[0]
        | .parent_id == $c.id and (.sources | index("hook")) and (.sources | index("transcript"))' <<<"$ev" >/dev/null \
        || fail "$s: API result not merged and linked: $ev"
done
imp_down

# 4. Another agent's hook payload (Codex, tagged in the spool) never becomes
# a Claude Code session: its sessions come from its own transcripts.
imp_hook codex "$(jq -nc '{session_id:"sess-import-cxhook",hook_event_name:"PreToolUse",cwd:"/tmp/demo",model:"gpt-5-codex",tool_name:"shell",tool_use_id:"cx-1",tool_input:{command:["bash","-lc","ls"]},turn_id:"t1",transcript_path:null}')"
[[ -s "$HELMLOCK_DATA_DIR/spool/codex-sess-import-cxhook.jsonl" ]] || fail "the Codex hook didn't spool"
hl import
expect_rc 0
[[ -z "$(imp_db "SELECT id FROM sessions WHERE id = 'sess-import-cxhook'")" ]] \
    || fail "a Codex hook payload became a session"

# Repeating the import changes nothing.
before="$(imp_db "SELECT count(*) FROM events")"
hl import
expect_contains "$out" "Imported 0 new events"
[[ "$(imp_db "SELECT count(*) FROM events")" == "$before" ]] || fail "re-import added events"
hl verify
expect_rc 0

e2e_done
