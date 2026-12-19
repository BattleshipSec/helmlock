#!/usr/bin/env bash
# Importing again is a no-op: for every agent, a second `helmlock import`
# (and a restarted `helmlock up`) adds no events, sessions, findings, ledger
# records or blobs, even after the source files are touched, rewritten with
# the same content, or a Cursor IDE database is re-saved. An import that
# only merges into existing events reports 0 new events.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/import.sh"
e2e_setup

imp_claude sess-import-r1
imp_codex sess-import-r2
imp_gemini sess-import-r3
imp_gemini_legacy sess-import-r4
imp_cursor sess-import-r5
imp_cursor_ide sess-import-r6
imp_copilot sess-import-r7

hl import
expect_rc 0
expect_contains "$out" "Imported 28 new events"
expect_contains "$out" "7 sessions, 28 events in total"

# Everything the store holds, as counts per table (the change token for the
# UI is derived from these).
snapshot() {
    imp_db "SELECT 'sessions', count(*) FROM sessions UNION ALL
            SELECT 'events', count(*) FROM events UNION ALL
            SELECT 'risk_tags', count(*) FROM risk_tags UNION ALL
            SELECT 'ledger', count(*) FROM ledger UNION ALL
            SELECT 'blobs', count(*) FROM blobs UNION ALL
            SELECT 'file_touches', count(*) FROM file_touches UNION ALL
            SELECT 'sightings', count(*) FROM secret_sightings UNION ALL
            SELECT 'fts', count(*) FROM events_fts UNION ALL
            SELECT 'event_rows', group_concat(id || seq || ts || coalesce(output_preview,'') || sources, '|') FROM (SELECT * FROM events ORDER BY id)"
}
first="$(snapshot)"
hl verify
records="$(grep -o 'Checked [0-9]* ledger records' <<<"$out")"

expect_same() {
    local now
    now="$(snapshot)"
    [[ "$now" == "$first" ]] || fail "$1: the store changed: $(diff <(echo "$first") <(echo "$now") | head -20)"
}

# 1. Plain re-import.
hl import
expect_rc 0
expect_contains "$out" "Imported 0 new events"
expect_same "second import"

# 2. Touched files (new modification times, same content). Cursor CLI times
# its events by the file's mtime: they must not move or duplicate.
sleep 1.1
find "$HOME" "$HELMLOCK_DATA_DIR/spool" -type f -exec touch {} +
hl import
expect_contains "$out" "Imported 0 new events"
expect_same "touched files"

# 3. The Cursor IDE database re-saved with the same rows (it is re-read on
# every change), and a Gemini legacy JSON file rewritten in place.
imp_cursor_ide sess-import-r6
legacy="$(find "$GEMINI_CLI_HOME/.gemini/tmp" -name 'session-*.json')"
cp "$legacy" "$E2E_TMP/legacy.json" && cat "$E2E_TMP/legacy.json" >"$legacy"
hl import
expect_contains "$out" "Imported 0 new events"
expect_same "re-saved sources"

# 4. A restarted server imports again at start: still nothing new.
for _ in 1 2; do
    imp_up --no-otlp || break
    expect_contains "$(cat "$E2E_TMP/up.log")" "Imported 0 new events"
    [[ "$(api /api/v1/sessions | jq '.sessions | length')" == 7 ]] || fail "API sessions after restart"
    imp_down
done
expect_same "restarted server"

hl verify
expect_rc 0
expect_contains "$out" "$records"

# 5. An import that only merges into existing events isn't "new": the
# transcript for a session the hooks already reported.
s=sess-import-r8
imp_hook claude-code "$(jq -nc --arg s $s '{session_id:$s,prompt_id:"r8-p1",hook_event_name:"UserPromptSubmit",cwd:"/tmp/demo",prompt:"merge only"}')"
hl import
expect_contains "$out" "Imported 1 new events"
f="$(imp_cc_file $s)"
imp_cc_prompt $s r8-u1 r8-p1 2026-03-06T10:00:00.000Z "merge only" >"$f"
hl import
expect_contains "$out" "Imported 0 new events"
[[ "$(imp_db "SELECT count(*), sources LIKE '%hook%' AND sources LIKE '%transcript%' FROM events WHERE session_id = '$s'")" == "1	1" ]] \
    || fail "hook and transcript prompt didn't merge: $(imp_db "SELECT kind, sources FROM events WHERE session_id = '$s'")"

e2e_done
