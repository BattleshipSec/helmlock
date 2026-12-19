#!/usr/bin/env bash
# History is kept: once imported, sessions and events stay (in the store,
# the API, search and exports, with `verify` passing) when the agent later
# deletes its transcripts (Claude Code's cleanup, a removed Codex rollout or
# Cursor chat), replaces a file with a shorter one, or rewinds a Gemini CLI
# chat. New records after such a change are still read.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/import.sh"
e2e_setup

imp_claude sess-import-h1
imp_claude sess-import-h2
imp_codex sess-import-h3
imp_cursor sess-import-h4
imp_cursor_ide sess-import-h5
imp_cursor_ide sess-import-h6
gm="session-2026-03-03T10-00-sess-import-h7"
imp_gemini sess-import-h7
hl import
expect_rc 0
total="$(imp_db "SELECT count(*) FROM events")"
[[ "$total" -gt 20 ]] || fail "too few events imported: $total"
cx="rollout-2026-03-02T10-00-00-sess-import-h3"
h1_events="$(imp_db "SELECT id, kind, output_preview, text_preview FROM events WHERE session_id = 'sess-import-h1' ORDER BY id")"

# 1. The agents delete their files: a Claude Code transcript, a Codex
# rollout, a Cursor CLI transcript, and a chat from the Cursor IDE database.
rm -f "$(imp_cc_file sess-import-h1)" "$(imp_codex_file sess-import-h3)" "$(imp_cursor_file sess-import-h4)"
python3 - "$HELMLOCK_CURSOR_USER_DIR/globalStorage/state.vscdb" <<'PY'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("DELETE FROM cursorDiskKV WHERE key LIKE '%sess-import-h5%'")
c.commit()
PY
hl import
expect_rc 0
[[ "$(imp_db "SELECT count(*) FROM events")" == "$total" ]] || fail "events lost after source files were deleted"
[[ "$(imp_db "SELECT id, kind, output_preview, text_preview FROM events WHERE session_id = 'sess-import-h1' ORDER BY id")" == "$h1_events" ]] \
    || fail "a deleted transcript's events changed"

# 2. A transcript replaced by a shorter one with different content: what was
# recorded stays, and the new record is read.
f2="$(imp_cc_file sess-import-h2)"
imp_cc_prompt sess-import-h2 h2-new-u1 h2-new-p1 2026-03-07T10:00:00.000Z "after the rewrite marker-h2-new" >"$f2"
hl import
expect_rc 0
[[ "$(imp_db "SELECT count(*) FROM events WHERE session_id = 'sess-import-h2'")" == 5 ]] \
    || fail "rewritten transcript: $(imp_db "SELECT kind, text_preview FROM events WHERE session_id = 'sess-import-h2'")"

# 3. Gemini CLI rewinds the chat and replaces the message list: the earlier
# messages stay recorded, the new one is added.
gf="$(find "$GEMINI_CLI_HOME/.gemini/tmp" -name "$gm.jsonl")"
{
    echo '{"$rewindTo":"m1"}'
    echo '{"$set":{"messages":[]}}'
    jq -nc '{id:"m3",timestamp:"2026-03-03T10:00:09.000Z",type:"user",content:[{text:"after the rewind marker-h7-new"}]}'
} >>"$gf"
hl import
expect_rc 0
gem="$(imp_db "SELECT kind, coalesce(text_preview, output_preview) FROM events WHERE session_id = '$gm' ORDER BY ts, seq")"
expect_contains "$gem" "marker-gm-reply"
expect_contains "$gem" "marker-gm-out"
expect_contains "$gem" "marker-h7-new"

hl verify
expect_rc 0
expect_contains "$out" "OK"

# 4. Through the API, search and export, from the store alone.
imp_up --no-otlp || {
    e2e_done
    exit 1
}
sessions="$(api /api/v1/sessions)"
for s in sess-import-h1 "$cx" sess-import-h4 sess-import-h5; do
    jq -e --arg s "$s" '.sessions | any(.id == $s)' <<<"$sessions" >/dev/null || fail "API lost session $s"
    [[ "$(imp_events "$s" | jq length)" -ge 3 ]] || fail "API lost events of $s"
done
[[ "$(imp_events "$cx" | jq '[.[] | select(.kind == "tool_result")][0].exit_code')" == 3 ]] || fail "deleted rollout: exit code lost"
[[ "$(api /api/v1/sessions/sess-import-h5 | jq -r .title)" == "Cursor IDE chat marker-ci-title" ]] || fail "deleted IDE chat: title lost"
[[ "$(api '/api/v1/search?q=marker-cc-out%20session:sess-import-h1' | jq '.hits | length')" == 1 ]] || fail "search lost a deleted transcript"
for fmt in json md html; do
    code="$(api_code "/api/v1/sessions/sess-import-h1/export?format=$fmt")"
    [[ "$code" == 200 ]] || fail "export $fmt of a deleted transcript: $code"
done
api "/api/v1/sessions/sess-import-h1/export?format=json" | jq -e '.events | length == 4' >/dev/null \
    || fail "json export of a deleted transcript"
imp_down

hl export sess-import-h1 --format json --no-redact -o "$E2E_TMP/raw.json"
expect_rc 0
jq -e '[.events[] | select(.raw_record != null)] | length == 4' "$E2E_TMP/raw.json" >/dev/null \
    || fail "raw records of a deleted transcript aren't kept: $(head -c 400 "$E2E_TMP/raw.json")"

e2e_done
