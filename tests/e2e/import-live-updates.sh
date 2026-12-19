#!/usr/bin/env bash
# Live updates while `helmlock up` runs (no restart): lines appended to each
# agent's transcripts, a new session file, hook payloads (Claude Code and
# Copilot CLI), a new Cursor IDE message, and an agent first used after
# start all show up in the REST API, and the SSE stream (`/api/v1/stream`)
# sends `ready` then `change`.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/import.sh"
e2e_setup

# Everything but Codex exists before start.
imp_claude sess-import-l1
gm="session-2026-03-03T10-00-sess-import-l3"
imp_gemini sess-import-l3
imp_cursor sess-import-l4
imp_cursor_ide sess-import-l5

imp_up --no-otlp || {
    e2e_done
    exit 1
}
pid="$IMP_PID"
[[ "$(curl -s -o /dev/null -w '%{http_code}' "$IMP_BASE/api/v1/stream")" == 401 ]] || fail "stream without the cookie isn't 401"
curl -sN -b "$E2E_TMP/jar" "$IMP_BASE/api/v1/stream" >"$E2E_TMP/sse.log" &
wait_for "grep -q '^event: ready' '$E2E_TMP/sse.log'" 10 || fail "SSE: no ready event"

# count SID: events of a session through the API.
count() { imp_events "$1" | jq length; }
# appears SID N WHAT: wait until the session has at least N events.
appears() {
    wait_for "[[ \$(count '$1') -ge $2 ]]" "${4:-15}" || fail "live: $3 didn't show up (session $1 has $(count "$1") events)"
}
changes() { grep -c '^event: change' "$E2E_TMP/sse.log"; }

# 1. Claude Code: appended lines, then a new session file.
before="$(changes)"
f1="$(imp_cc_file sess-import-l1)"
{
    imp_cc_prompt sess-import-l1 l1-u9 l1-p9 2026-03-08T10:00:00.000Z "live prompt marker-live-cc"
    imp_cc_text sess-import-l1 l1-a9 2026-03-08T10:00:01.000Z "live reply"
} >>"$f1"
appears sess-import-l1 6 "an appended Claude Code line"
api '/api/v1/search?q=marker-live-cc' | jq -e '.hits | length == 1' >/dev/null || fail "live event not searchable"
wait_for "[[ \$(changes) -gt $before ]]" 5 || fail "SSE: no change event after new events"
imp_claude sess-import-l2
appears sess-import-l2 4 "a new Claude Code session file"
api /api/v1/sessions | jq -e '.sessions | any(.id == "sess-import-l2")' >/dev/null || fail "new session not listed"

# 2. Gemini CLI: the next message, and a rewrite of it with its result.
gf="$(find "$GEMINI_CLI_HOME/.gemini/tmp" -name "$gm.jsonl")"
jq -nc '{id:"m9",timestamp:"2026-03-08T10:00:02.000Z",type:"user",content:[{text:"live gemini marker-live-gm"}]}' >>"$gf"
appears "$gm" 5 "an appended Gemini CLI message"

# 3. Cursor CLI: a new turn.
jq -nc '{role:"user",message:{content:[{type:"text",text:"<user_query>\nlive cursor marker-live-cu\n</user_query>"}]}}' \
    >>"$(imp_cursor_file sess-import-l4)"
appears sess-import-l4 4 "an appended Cursor CLI line"

# 4. Cursor IDE: a new bubble in an existing chat.
python3 - "$HELMLOCK_CURSOR_USER_DIR/globalStorage/state.vscdb" <<'PY'
import json, sqlite3, sys
c = sqlite3.connect(sys.argv[1])
key = "composerData:sess-import-l5"
data = json.loads(c.execute("SELECT value FROM cursorDiskKV WHERE key = ?", (key,)).fetchone()[0])
data["fullConversationHeadersOnly"].append({"bubbleId": "b3", "type": 1})
c.execute("INSERT INTO cursorDiskKV VALUES (?, ?)", (key, json.dumps(data)))
c.execute("INSERT INTO cursorDiskKV VALUES (?, ?)", ("bubbleId:sess-import-l5:b3", json.dumps(
    {"bubbleId": "b3", "type": 1, "text": "live ide marker-live-ci", "createdAt": 1772618410000})))
c.commit()
PY
appears sess-import-l5 6 "a new Cursor IDE message"

# 5. Hook payloads: Claude Code (a session only the hooks know so far) and
# Copilot CLI.
imp_hook claude-code '{"session_id":"sess-import-l6","prompt_id":"l6-p1","hook_event_name":"UserPromptSubmit","cwd":"/tmp/demo","prompt":"live hook marker-live-hook"}'
appears sess-import-l6 1 "a Claude Code hook payload"
imp_copilot sess-import-l7
appears sess-import-l7 3 "Copilot CLI hook payloads"

# 6. An agent first used after start (Codex CLI's directory didn't exist),
# then appended to.
cx="rollout-2026-03-02T10-00-00-sess-import-l8"
imp_codex sess-import-l8
appears "$cx" 5 "a Codex CLI session that started after helmlock" 20
jq -nc '{timestamp:"2026-03-02T10:00:09.000Z",type:"event_msg",payload:{type:"user_message",message:"live codex marker-live-cx"}}' \
    >>"$(imp_codex_file sess-import-l8)"
appears "$cx" 6 "an appended Codex CLI line" 20

# The same process all along, and the SSE stream kept sending changes.
kill -0 "$pid" 2>/dev/null || fail "helmlock up exited: $(tail -5 "$E2E_TMP/up.log")"
[[ "$(changes)" -ge 3 ]] || fail "SSE: only $(changes) change events: $(cat "$E2E_TMP/sse.log")"
[[ "$(head -1 "$E2E_TMP/sse.log")" == "event: ready" ]] || fail "SSE: first event isn't ready"
expect_contains "$(cat "$E2E_TMP/up.log")" "Also recording: Codex CLI."
imp_down

# Nothing was lost or doubled: a fresh import finds nothing new.
hl import
expect_contains "$out" "Imported 0 new events"
hl verify
expect_rc 0

e2e_done
