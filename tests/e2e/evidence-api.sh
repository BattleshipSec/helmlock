#!/usr/bin/env bash
# Every endpoint of the local HTTP API (docs/api.md), signed in and not:
# status codes, response shapes, request rules (Host, Origin, fetch site,
# methods, CSRF), security headers, paging and the live stream.
# The team server's endpoints are evidence-api-team.sh.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/evidence.sh"
e2e_setup

ev_transcript sess-api-1
ev_transcript_other sess-api-2
hl import
ev_block sess-api-1
hl import
expect_rc 0
ev_start_up

# keys PATH EXPECTED-SORTED-KEYS [python expr giving the object, default j]
keys() {
    ev_get "$1"
    [[ "$code" == 200 ]] || { fail "GET $1: HTTP $code ${out:0:200}"; return; }
    local got
    got="$(ev_json "sorted(${3:-j})")" || { fail "GET $1: not the JSON expected: ${out:0:200}"; return; }
    [[ "$got" == "$2" ]] || fail "GET $1 ${3:-}: keys $got, expected $2"
}
check() { # python condition over j, message
    [[ "$(ev_json "$1")" == true ]] || fail "$2"
}

SESSION='["action_count", "agent", "cost_usd", "ended_at", "event_count", "files_changed", "git_branch", "id", "models", "project_path", "risk_counts", "risk_max", "started_at", "title", "tokens"]'
EVENT='["agent_id", "classes", "context", "duration_ms", "exit_code", "exit_code_origin", "file", "id", "input", "input_truncated", "is_error", "kind", "model", "origin", "output", "parent_id", "parent_span_id", "prompt_id", "raw", "risk_max", "risks", "seq", "sources", "span_id", "surface", "text", "tool_name", "tool_use_id", "trace_id", "ts"]'
RISKITEM='["event_id", "kind", "project_path", "risk", "session_id", "session_title", "summary", "tool_name", "ts"]'
RISK='["controls", "explanation", "heuristic", "owasp_id", "rule_id", "severity", "title"]'

# --- Every endpoint, signed in --------------------------------------------------
keys /api/v1/meta '["api", "name", "version"]'
check 'j["api"] == "v1" and j["name"] == "helmlock"' "meta values"
keys /api/v1/me '["mode"]'
check 'j == {"mode": "local"}' "local /me"

keys /api/v1/sessions '["sessions"]'
keys /api/v1/sessions "$SESSION" 'j["sessions"][0]'
check '[s["id"] for s in j["sessions"]] == ["sess-api-1", "sess-api-2"]' "sessions not most recent first"
keys /api/v1/sessions/sess-api-1 "$SESSION"
check 'sorted(j["tokens"]) == ["cache_creation", "cache_read", "input", "output"]' "session tokens"
check 'j["risk_max"] == "high" and j["risk_counts"].get("high", 0) >= 1' "session risk_max/risk_counts: $out"
ev_get '/api/v1/sessions?limit=1&offset=1'
check '[s["id"] for s in j["sessions"]] == ["sess-api-2"]' "sessions paging"
ev_get /api/v1/sessions/no-such
expect_code 404 "unknown session"
check 'j == {"error": "not found"}' "404 body"

keys /api/v1/sessions/sess-api-1/events '["events", "next_offset", "total"]'
check 'all(sorted(e) == '"$(printf '%s' "$EVENT" | tr '"' "'")"' or set(e) <= set('"$(printf '%s' "$EVENT" | tr '"' "'")"') for e in j["events"])' "event fields"
check '[(e["ts"], e["seq"]) for e in j["events"]] == sorted((e["ts"], e["seq"]) for e in j["events"])' "events not in (ts, seq) order"
check 'all(sorted(e["output"]) == ["bytes", "has_full", "preview", "truncated"] for e in j["events"] if e["output"])' "event output fields"
check 'any(r["rule_id"] == "secret-read.ssh" and sorted(r) == '"$(printf '%s' "$RISK" | tr '"' "'")"' for e in j["events"] for r in e["risks"])' "event risks"
# A tool call and its result share tool_use_id; the result's parent is the call.
check 'all(any(c["id"] == r["parent_id"] and c["tool_use_id"] == r["tool_use_id"] for c in j["events"]) for r in j["events"] if r["kind"] == "tool_result")' "tool_result linkage"
check 'isinstance([e for e in j["events"] if e["kind"] == "shell_command"][0]["input"], dict)' "input not parsed JSON"
total="$(ev_json 'j["total"]')"
ev_get '/api/v1/sessions/sess-api-1/events?limit=2'
check "len(j['events']) == 2 and j['total'] == $total and j['next_offset'] == 2" "events paging: $(ev_json '[len(j["events"]), j["total"], j["next_offset"]]')"
ev_get "/api/v1/sessions/sess-api-1/events?offset=$total"
check 'j["events"] == [] and j["next_offset"] is None' "events past the end"
ev_get /api/v1/sessions/no-such/events
expect_code 404 "events of an unknown session"

keys /api/v1/sessions/sess-api-1/decisions '["decisions", "integrity"]'
check 'len(j["decisions"]) == 1' "decisions count"
keys /api/v1/sessions/sess-api-1/decisions '["approval", "decision", "enforced", "event_id", "fail_mode", "guidance", "id", "message", "paused", "phase", "rules", "signed", "summary", "tool_use_id", "ts"]' 'j["decisions"][0]'
check 'j["decisions"][0]["decision"] == "block" and j["decisions"][0]["enforced"] and j["decisions"][0]["signed"] and j["decisions"][0]["phase"] == "pre"' "block decision"
check 'j["decisions"][0]["rules"] == [{"id": "secret-read.ssh", "decision": "block"}]' "decision rules"
check 'j["decisions"][0]["event_id"] is not None' "decision not linked to its event"
ev_get /api/v1/sessions/no-such/decisions
expect_code 404 "decisions of an unknown session"
ev_get /api/v1/integrity
expect_code 200 integrity
check 'isinstance(j, list)' "integrity is a list"

ev_get /api/v1/events/no-such/chain
expect_code 404 "chain of an unknown event"
ev_get /api/v1/sessions/sess-api-1/events
eid="$(ev_json '[e["id"] for e in j["events"] if e["kind"] == "shell_command"][0]')"
keys "/api/v1/events/$eid/chain" '["event_id", "note", "session_id", "steps"]'
check 'j["steps"][-1]["event"]["id"] == j["event_id"] and j["steps"][0]["relation"] == "prompt"' "chain steps"
check 'all({"relation", "why", "event"} <= set(s) for s in j["steps"])' "chain step fields"

keys /api/v1/search?q=quokka '["hits", "more"]'
ev_get '/api/v1/search?q=qu'
expect_code 400 "short search term"
check 'isinstance(j["error"], str)' "search 400 body"

keys /api/v1/risks '["items"]'
keys /api/v1/risks "$RISKITEM" 'j["items"][0]'
keys /api/v1/risks "$RISK" 'j["items"][0]["risk"]'
ev_get '/api/v1/risks?min=high'
check 'j["items"] and all(i["risk"]["severity"] in ("high", "critical") for i in j["items"])' "risks min=high"
ev_get '/api/v1/risks?rule=secret-read'
check 'j["items"] and all(i["risk"]["rule_id"].startswith("secret-read") for i in j["items"])' "risks rule prefix"
ev_get '/api/v1/risks?control=SOC2:CC6.1'
check 'j["items"] and all("SOC2:CC6.1" in i["risk"]["controls"] for i in j["items"])' "risks control"
ev_get '/api/v1/risks?control=ATLAS:AML.T0109'
check 'j["items"] == []' "risks control with no findings"
ev_get '/api/v1/risks?limit=1'
check 'len(j["items"]) == 1' "risks limit"

keys /api/v1/risks/summary '["rules"]'
keys /api/v1/risks/summary '["controls", "count", "heuristic", "last_ts", "owasp_id", "rule_id", "severity", "title"]' 'j["rules"][0]'

keys /api/v1/controls '["custom", "disclaimer", "frameworks"]'
keys /api/v1/controls '["controls", "id", "name", "url", "verified"]' 'j["frameworks"][0]'
keys /api/v1/controls '["control", "events", "findings", "id", "last_ts", "max_severity", "rules", "title", "url"]' 'j["frameworks"][0]["controls"][0]'
check '{f["id"] for f in j["frameworks"]} >= {"SOC2", "OWASP-ASI", "ATLAS"}' "control frameworks"
check 'any(c["control"] == "SOC2:CC6.1" and c["findings"] >= 1 for f in j["frameworks"] for c in f["controls"])' "CC6.1 finding count"
check '"compliance" in j["disclaimer"].lower()' "controls disclaimer"

OVERVIEW='["by_severity", "events", "injection", "ledger", "new_domains", "new_mcp_servers", "risky", "secret_exposures", "secrets", "sessions", "sessions_with_findings", "since"]'
keys /api/v1/overview "$OVERVIEW"
keys /api/v1/overview '["checkpoints", "last_checkpoint_at", "records", "uncovered"]' 'j["ledger"]'
for k in risky secrets injection secret_exposures; do
    keys /api/v1/overview '["count", "latest", "sessions"]' "j['$k']"
done
keys /api/v1/overview '["event_id", "first_seen", "kind", "session_id", "session_title", "value"]' 'j["new_domains"][0]'
# `sessions` and `events` are all-time totals; the rest follows the window.
ev_get '/api/v1/overview?days=1'
check 'j["sessions"] == 2 and j["sessions_with_findings"] == 1 and j["since"] > 0' "overview days=1: $out"
ev_get '/api/v1/overview?days=0'
check 'j["sessions"] == 2 and j["since"] == 0' "overview all time"

keys /api/v1/verify '["blobs_checked", "blobs_pruned", "checkpoints", "deletions", "last_checkpoint_at", "ok", "problem", "records", "rows_pruned", "sessions_forgotten", "uncovered"]'
check 'j["ok"] is True and j["problem"] is None and j["records"] > 0' "verify"

keys /api/v1/inventory '["changes", "servers", "tools"]'
keys /api/v1/inventory '["agent", "changed_at", "description", "first_seen", "last_seen", "name", "server", "uses"]' 'j["tools"][0]'
check '{(t["server"], t["name"]) for t in j["tools"]} >= {("", "Bash"), ("", "Read"), ("", "Edit")}' "inventory tools"

keys /api/v1/files '["files"]'
keys /api/v1/files '["edits", "last_ts", "path", "reads", "risk_max", "sessions", "touches"]' 'j["files"][0]'
ev_get '/api/v1/files?q=parser&sort=recent'
check '[f["path"] for f in j["files"]] == ["/tmp/evother/src/parser.rs"] and j["files"][0]["risk_max"] == "none"' "files q filter"
ev_get '/api/v1/files?q=no-such-file'
check 'j["files"] == []' "files q with no match"
keys '/api/v1/files/touches?path=/tmp/evother/src/parser.rs' '["touches"]'
keys '/api/v1/files/touches?path=/tmp/evother/src/parser.rs' '["event_id", "op", "session_id", "session_title", "ts"]' 'j["touches"][0]'
check '[t["ts"] for t in j["touches"]] == sorted([t["ts"] for t in j["touches"]], reverse=True)' "touches newest first"
ev_get /api/v1/files/touches
expect_code 400 "touches without a path"

keys /api/v1/approvals '["approvals", "csrf"]'
check 'j["approvals"] == [] and len(j["csrf"]) == 64' "approvals list"
csrf="$(ev_json 'j["csrf"]')"

keys '/api/v1/simulate?rule=secret-read.env-file&decision=block&days=30' '["actions", "command", "days", "decision", "events", "examples", "projects", "rule_id", "sessions", "snippet"]'
check 'j["actions"] == 1 and j["command"] == "helmlock policy set secret-read.env-file block"' "simulate values"
keys '/api/v1/simulate?rule=secret-read.env-file&decision=block' '["event_id", "kind", "session_id", "summary", "ts"]' 'j["examples"][0]'
for bad in 'rule=no-such-rule&decision=block' 'rule=secret-read.ssh&decision=bogus' 'rule=secret-read.ssh' ''; do
    ev_get "/api/v1/simulate?$bad"
    expect_code 400 "simulate $bad"
done

ev_get /api/v1/no-such-endpoint
expect_code 404 "unknown API path"
check 'j == {"error": "not found"}' "unknown API path body"

# The stream: `ready` on connect, then `change` when new data is stored.
curl -s -N -b "$EV_JAR" "$EV_BASE/api/v1/stream" >stream.txt 2>/dev/null &
wait_for "grep -q '^event: ready' stream.txt" 10 || fail "stream: no ready event"
ev_transcript sess-api-3
wait_for "grep -q '^event: change' stream.txt" 30 || fail "stream: no change event after a new transcript"
ev_get /api/v1/sessions/sess-api-3
expect_code 200 "the live-imported session"

# --- Without the cookie: every API path is 401 JSON, pages an HTML note ----------
for path in /api/v1/meta /api/v1/sessions /api/v1/sessions/sess-api-1 /api/v1/sessions/sess-api-1/events \
    /api/v1/sessions/sess-api-1/decisions /api/v1/integrity "/api/v1/events/$eid/chain" '/api/v1/search?q=quokka' \
    /api/v1/risks /api/v1/risks/summary /api/v1/controls /api/v1/overview /api/v1/verify /api/v1/inventory \
    /api/v1/files '/api/v1/files/touches?path=x' /api/v1/stream /api/v1/approvals '/api/v1/simulate?rule=x&decision=block' \
    '/api/v1/sessions/sess-api-1/export?format=json' /api/v1/me /api/v1/no-such-endpoint; do
    out="$(curl -s -m 5 -w '\n%{http_code}' "$EV_BASE$path")"
    code="${out##*$'\n'}"
    out="${out%$'\n'*}"
    [[ "$code" == 401 && "$out" == '{"error":"unauthorized"}' ]] || fail "no cookie, $path: HTTP $code $out"
    out="$(curl -s -m 5 -w '\n%{http_code}' -b "helmlock_$EV_PORT=wrong" "$EV_BASE$path")"
    [[ "${out##*$'\n'}" == 401 ]] || fail "wrong cookie, $path: ${out##*$'\n'}"
done
for path in / /sessions /risks; do
    out="$(curl -s -D - "$EV_BASE$path")"
    [[ "$out" == *" 401 "* && "$out" == *"/auth?t="* ]] || fail "page $path without the cookie: ${out:0:200}"
done

# --- Sign-in ----------------------------------------------------------------------
hdrs="$(curl -s -D - -o /dev/null "$EV_LOGIN" | tr -d '\r')"
[[ "$hdrs" == *"HTTP/1.1 303"* && "$hdrs" == *$'\nlocation: /\n'* ]] || fail "sign-in redirect: $hdrs"
grep -qiE "^set-cookie: helmlock_$EV_PORT=[0-9a-f]{64}; HttpOnly; SameSite=Strict; Path=/$" <<<"$hdrs" || fail "sign-in cookie: $hdrs"
[[ "$hdrs" != *"${EV_LOGIN##*t=}"* ]] || fail "the cookie is the sign-in token"
# The link stays valid; a wrong token doesn't sign in.
code="$(curl -s -o /dev/null -w '%{http_code}' "$EV_LOGIN")"
expect_code 303 "sign-in link reused"
hdrs="$(curl -s -D - -o /dev/null "$EV_BASE/auth?t=00${EV_LOGIN##*t=}" | tr -d '\r')"
[[ "$hdrs" == *" 401 "* && "$hdrs" != *set-cookie* ]] || fail "wrong token: $hdrs"
hdrs="$(curl -s -D - -o /dev/null "$EV_BASE/auth" | tr -d '\r')"
[[ "$hdrs" == *" 401 "* && "$hdrs" != *set-cookie* ]] || fail "no token: $hdrs"

# --- Request rules ----------------------------------------------------------------
req() { # expected-code description curl-args...
    local want="$1" what="$2"
    shift 2
    code="$(curl -s -o /dev/null -w '%{http_code}' -b "$EV_JAR" "$@")"
    [[ "$code" == "$want" ]] || fail "$what: HTTP $code, expected $want"
}
req 200 "Host 127.0.0.1" "$EV_BASE/api/v1/meta"
cookie="$(awk -v n="helmlock_$EV_PORT" '$6 == n {print n "=" $7}' "$EV_JAR")"
req 200 "Host localhost" -H "Host: localhost:$EV_PORT" -H "Cookie: $cookie" "$EV_BASE/api/v1/meta"
req 403 "foreign Host" -H "Host: evil.example.com" "$EV_BASE/api/v1/meta"
req 403 "Host without port" -H "Host: 127.0.0.1" "$EV_BASE/api/v1/meta"
req 403 "foreign Host on /auth" -H "Host: evil.example.com:$EV_PORT" "$EV_LOGIN"
req 200 "same Origin" -H "Origin: $EV_BASE" "$EV_BASE/api/v1/meta"
req 200 "localhost Origin" -H "Origin: http://localhost:$EV_PORT" "$EV_BASE/api/v1/meta"
req 403 "foreign Origin" -H "Origin: https://evil.example.com" "$EV_BASE/api/v1/meta"
req 403 "null Origin" -H "Origin: null" "$EV_BASE/api/v1/meta"
req 403 "cross-site fetch" -H "Sec-Fetch-Site: cross-site" "$EV_BASE/api/v1/meta"
req 200 "same-site fetch" -H "Sec-Fetch-Site: same-origin" "$EV_BASE/api/v1/meta"
req 200 HEAD -I "$EV_BASE/api/v1/meta"
for m in POST PUT DELETE PATCH OPTIONS; do
    req 405 "$m" -X "$m" "$EV_BASE/api/v1/meta"
done

# Answering an approval: POST needs Origin and the CSRF token, else 405.
body='{"verdict":"approved","scope":"once","automated":false}'
post() { curl -s -w '\n%{http_code}' -X POST -H 'Content-Type: application/json' -d "$body" "$@" "$EV_BASE/api/v1/approvals/apr-none"; }
for args in "-b $EV_JAR -H X-Helmlock-Csrf:$csrf" "-b $EV_JAR -H Origin:$EV_BASE" "-b $EV_JAR -H Origin:$EV_BASE -H X-Helmlock-Csrf:wrong"; do
    # shellcheck disable=SC2086
    out="$(post $args)"
    [[ "${out##*$'\n'}" == 405 ]] || fail "approval POST ($args): ${out##*$'\n'}"
done
out="$(post -H "Origin: $EV_BASE" -H "X-Helmlock-Csrf: $csrf")"
[[ "${out##*$'\n'}" == 401 ]] || fail "approval POST without the cookie: ${out##*$'\n'}"
out="$(post -b "$EV_JAR" -H "Origin: https://evil.example.com" -H "X-Helmlock-Csrf: $csrf")"
[[ "${out##*$'\n'}" == 403 ]] || fail "approval POST from another origin: ${out##*$'\n'}"
out="$(post -b "$EV_JAR" -H "Origin: $EV_BASE" -H "X-Helmlock-Csrf: $csrf")"
code="${out##*$'\n'}"
out="${out%$'\n'*}"
expect_code 409 "answering an unknown request"
expect_not_contains "$out" "file is unreadable"
expect_contains "$out" "unknown"
body='{"verdict":"approved","scope":"once","automated":true}'
out="$(post -b "$EV_JAR" -H "Origin: $EV_BASE" -H "X-Helmlock-Csrf: $csrf")"
[[ "${out##*$'\n'}" == 403 ]] || fail "automated answer: ${out##*$'\n'}"
# Other POST paths stay closed, even with the token.
code="$(curl -s -o /dev/null -w '%{http_code}' -b "$EV_JAR" -X POST -H "Origin: $EV_BASE" -H "X-Helmlock-Csrf: $csrf" "$EV_BASE/api/v1/meta")"
expect_code 405 "POST elsewhere with the CSRF token"

# --- Security headers on every response, signed in or not -----------------------------
CSP="default-src 'self'; img-src 'self' data:; connect-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
for args in "-b $EV_JAR $EV_BASE/api/v1/meta" "$EV_BASE/api/v1/meta" "-b $EV_JAR $EV_BASE/" "$EV_BASE/" \
    "-H Host:evil.example.com $EV_BASE/" "-X POST $EV_BASE/api/v1/meta" "$EV_BASE/auth?t=bad"; do
    # shellcheck disable=SC2086
    h="$(curl -s -D - -o /dev/null $args | tr -d '\r' | tr '[:upper:]' '[:lower:]')"
    lc_csp="$(tr '[:upper:]' '[:lower:]' <<<"$CSP")"
    for want in "content-security-policy: $lc_csp" "x-content-type-options: nosniff" "x-frame-options: deny" \
        "referrer-policy: no-referrer" "cross-origin-opener-policy: same-origin" "cross-origin-resource-policy: same-origin"; do
        [[ "$h" == *"$want"* ]] || fail "headers ($args): missing '$want'"
    done
done
h="$(curl -s -D - -o /dev/null -b "$EV_JAR" "$EV_BASE/api/v1/sessions" | tr -d '\r' | tr '[:upper:]' '[:lower:]')"
[[ "$h" == *"cache-control: no-store"* ]] || fail "API response without Cache-Control: no-store"

# The UI is served from the same origin; unknown extension-less paths are the app.
ev_get /sessions/sess-api-1
expect_code 200 "client-side route"
expect_contains "$out" "<div id=\"root\">"

e2e_done
