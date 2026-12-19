#!/usr/bin/env bash
# Search filters (docs/api.md, "Query language"), through the API and the
# CLI, on two synthetic sessions: a risky one now (evdemo) and a quiet one
# three days ago (evother).
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/evidence.sh"
e2e_setup

ev_transcript sess-search-1
ev_transcript_other sess-search-2
hl import
expect_rc 0
ev_start_up

urlq() { python3 -I -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1]))' "$1"; }
# search QUERY: hits as "session-suffix:kind:tool" lines, sorted, in $hits.
search() {
    ev_get "/api/v1/search?q=$(urlq "$1")${2:-}"
    hits="$(printf '%s' "$out" | python3 -I -c '
import json, sys
j = json.load(sys.stdin)
print("\n".join(sorted("%s:%s:%s" % (h["session_id"][-1], h["kind"], h["tool_name"] or "-") for h in j.get("hits", []))))
' 2>/dev/null)"
}
# expect_hits QUERY EXPECTED (newline-separated, sorted)
expect_hits() {
    search "$1"
    [[ "$code" == 200 ]] || { fail "search '$1': HTTP $code $out"; return; }
    [[ "$hits" == "$2" ]] || fail "search '$1': got [${hits//$'\n'/, }], expected [${2//$'\n'/, }]"
}
nl=$'\n'

expect_hits quokka "2:assistant_message:-${nl}2:file_edit:Edit${nl}2:user_prompt:-"
expect_hits '"quokka parser"' "2:assistant_message:-${nl}2:user_prompt:-"
expect_hits 'quokka kind:edit' "2:file_edit:Edit"
expect_hits 'kind:read' "2:file_read:Read"
expect_hits 'kind:prompt' "1:user_prompt:-${nl}2:user_prompt:-"
expect_hits 'kind:shell' "1:shell_command:Bash${nl}1:shell_command:Bash"
expect_hits 'tool:Bash kind:shell' "1:shell_command:Bash${nl}1:shell_command:Bash"
expect_hits 'tool:Ba*' "1:shell_command:Bash${nl}1:shell_command:Bash${nl}1:tool_result:Bash${nl}1:tool_result:Bash"
expect_hits 'tool:mcp__*' ""
expect_hits 'path:.env' "1:shell_command:Bash"
expect_hits 'path:parser.rs kind:edit' "2:file_edit:Edit"
expect_hits 'risk:any' "1:shell_command:Bash${nl}1:shell_command:Bash"
expect_hits 'risk:secret-read' "1:shell_command:Bash"
expect_hits 'risk:critical' ""
expect_hits 'control:SOC2:CC6.1' "1:shell_command:Bash${nl}1:shell_command:Bash"
expect_hits 'control:OWASP-ASI' "1:shell_command:Bash${nl}1:shell_command:Bash"
expect_hits 'control:ATLAS:AML.T0109' ""
expect_hits 'origin:user' "1:user_prompt:-${nl}2:user_prompt:-"
expect_hits 'surface:cognitive project:evother' "2:assistant_message:-${nl}2:user_prompt:-"
expect_hits 'project:evother kind:edit' "2:file_edit:Edit"
expect_hits 'session:sess-search-2 kind:read' "2:file_read:Read"
# The token in the curl command is redacted, but the event is still classed.
search 'class:secret kind:shell'
[[ "$hits" == *"1:shell_command:Bash"* && "$hits" != *"2:"* ]] || fail "class:secret: $hits"
# after/before: UTC dates, before exclusive.
cut="$(python3 -I -c 'import time;print(time.strftime("%Y-%m-%d", time.gmtime(time.time()-86400)))')"
search "after:$cut"
[[ -n "$hits" && "$hits" != *"2:"* ]] || fail "after:$cut: $hits"
search "before:$cut"
[[ -n "$hits" && "$hits" != *"1:"* ]] || fail "before:$cut: $hits"
search "before:${cut}T00:00:00Z kind:edit"
[[ "$hits" == "2:file_edit:Edit" ]] || fail "before with a time: $hits"
# A URL is plain text, not a filter.
expect_hits 'https://api.example.com/status' "1:shell_command:Bash"

# Hit shape: snippet segments with `hit` marks, newest first, and paging.
search quokka
[[ "$(ev_json 'sorted(j)')" == '["hits", "more"]' ]] || fail "search keys: $(ev_json 'sorted(j)')"
[[ "$(ev_json 'sorted(j["hits"][0])')" == '["event_id", "kind", "project_path", "risk_max", "session_id", "session_title", "snippet", "tool_name", "ts"]' ]] ||
    fail "hit fields: $(ev_json 'sorted(j["hits"][0])')"
[[ "$(ev_json 'all(any(s["hit"] and "quokka" in s["text"].lower() for s in h["snippet"]) for h in j["hits"])')" == true ]] ||
    fail "snippets don't mark the match"
[[ "$(ev_json '[h["ts"] for h in j["hits"]] == sorted([h["ts"] for h in j["hits"]], reverse=True)')" == true ]] || fail "hits not newest first"
search quokka "&limit=1"
[[ "$(ev_json '[len(j["hits"]), j["more"]]')" == '[1, true]' ]] || fail "limit=1: $(ev_json '[len(j["hits"]), j["more"]]')"
search quokka "&limit=1&offset=2"
[[ "$(ev_json '[len(j["hits"]), j["more"]]')" == '[1, false]' ]] || fail "offset=2: $(ev_json '[len(j["hits"]), j["more"]]')"
# Hostile text comes back as plain text in snippets, never markup.
search pwned
[[ "$(ev_json 'all(isinstance(s["text"], str) for h in j["hits"] for s in h["snippet"])')" == true ]] || fail "snippet segments"

# Malformed queries: 400 with an explanation.
for bad in qu 'kind:bogus' 'after:notadate' 'surface:bogus' 'class:bogus' 'origin:bogus'; do
    search "$bad"
    [[ "$code" == 400 && "$(ev_json 'j["error"]')" != "" ]] || fail "malformed '$bad': HTTP $code $out"
done
code="$(curl -s -o /dev/null -w '%{http_code}' "$EV_BASE/api/v1/search?q=quokka")"
expect_code 401 "search without the cookie"

# The CLI uses the same language.
hl search 'kind:edit quokka'
expect_rc 0
expect_contains "$out" "sess-search-2"
expect_contains "$out" "[quokka]"
expect_contains "$out" "1 result"
hl search 'path:.env risk:medium'
expect_rc 0
expect_contains "$out" "sess-search-1"
expect_not_contains "$out" "sess-search-2"
hl search 'kind:bogus'
[[ "$rc" != 0 ]] || fail "CLI accepted a malformed query"
hl search --help
for f in surface: class: origin: control:; do expect_contains "$out" "$f"; done

e2e_done
