#!/usr/bin/env bash
# The OTLP/HTTP receiver of `helmlock up` (docs/otel.md): an SDK agent's
# GenAI spans become a session with a shell call and its result, keeping
# trace and span ids, and feed the tool inventory; Claude Code's log events
# merge with its transcript; browsers, compression and other content types
# are refused; a taken port doesn't stop helmlock; --no-otlp turns it off.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/import.sh"
e2e_setup

# A Claude Code transcript that the OTLP log events should merge into.
f="$(imp_cc_file sess-import-otcc)"
mkdir -p "$(dirname "$f")"
{
    imp_cc_prompt sess-import-otcc otcc-u1 otcc-p1 2026-03-05T10:00:00.000Z "otel merge prompt"
    imp_cc_bash sess-import-otcc otcc-a1 2026-03-05T10:00:01.000Z toolu_otcc "echo otel-merge"
} >"$f"

imp_up || {
    e2e_done
    exit 1
}
expect_contains "$(cat "$E2E_TMP/up.log")" "Receiving OpenTelemetry"

post() { # PATH BODY [curl args…]: prints the HTTP status
    local p="$1" b="$2"
    shift 2
    curl -s -o "$E2E_TMP/post.out" -w '%{http_code}' -X POST "$IMP_OTLP$p" --data-binary "$b" "$@"
}

trace="0af7651916cd43dd8448eb211c80319c"
span="b7ad6b7169203331"
body="$(imp_otlp_tool_span sess-import-otel "$trace" "$span" call-otel-1 "echo otel-cmd" "otel-result-text")"

# Refusals first: nothing of these may be recorded.
[[ "$(post /v1/traces "$body" -H 'Content-Type: application/json' -H 'Origin: http://evil.test')" == 403 ]] \
    || fail "a request with Origin wasn't refused"
[[ "$(post /v1/traces "$body" -H 'Content-Type: text/plain')" == 415 ]] || fail "text/plain wasn't refused"
[[ "$(post /v1/traces "$body" -H 'Content-Type: application/json' -H 'Content-Encoding: gzip')" == 415 ]] \
    || fail "a compressed body wasn't refused"
[[ "$(post /v1/traces '{not json' -H 'Content-Type: application/json')" == 400 ]] || fail "malformed JSON isn't 400"
big="$E2E_TMP/big.json"
head -c $((9 * 1024 * 1024)) /dev/zero | tr '\0' 'a' >"$big"
code="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$IMP_OTLP/v1/traces" -H 'Content-Type: application/json' --data-binary "@$big")"
[[ "$code" == 413 ]] || fail "a body over 8 MiB got $code, want 413"
[[ -z "$(cat "$HELMLOCK_DATA_DIR"/spool/otlp/*.jsonl 2>/dev/null)" ]] || fail "a refused request was spooled"

# Metrics are accepted and ignored.
[[ "$(post /v1/metrics '{"resourceMetrics":[]}' -H 'Content-Type: application/json')" == 200 ]] \
    || fail "metrics weren't accepted"

# An SDK agent's tool span.
[[ "$(post /v1/traces "$body" -H 'Content-Type: application/json')" == 200 ]] || fail "traces POST: $(cat "$E2E_TMP/post.out")"
wait_for "[[ \$(imp_events sess-import-otel | jq length) -ge 2 ]]" 20 || fail "the OTLP session never showed up in the API"
ev="$(imp_events sess-import-otel)"
[[ "$(api /api/v1/sessions/sess-import-otel | jq -r .agent)" == otel-sdk ]] || fail "agent isn't otel-sdk"
jq -e --arg t "$trace" --arg s "$span" '
    (map(select(.kind == "shell_command"))[0]) as $c
    | (map(select(.kind == "tool_result"))[0]) as $r
    | $c.trace_id == $t and $c.span_id == $s and $c.tool_use_id == "call-otel-1"
      and $c.input.command == "echo otel-cmd" and ($c.sources == ["otlp"])
      and $r.parent_id == $c.id and $r.duration_ms == 1500 and $r.output.preview == "otel-result-text"
      and $r.trace_id == $t' <<<"$ev" >/dev/null || fail "OTLP tool span mapped wrongly: $ev"
api /api/v1/inventory | jq -e '.tools[] | select(.name == "run_command" and .agent == "otel-sdk" and .description == "Runs a shell command")' >/dev/null \
    || fail "tool description not in the inventory: $(api /api/v1/inventory)"
[[ "$(api '/api/v1/search?q=otel-result-text' | jq '.hits | length')" -ge 1 ]] || fail "OTLP result not searchable"

# The same span again (an exporter retry) doesn't duplicate anything.
post /v1/traces "$body" -H 'Content-Type: application/json' >/dev/null
sleep 1.5
[[ "$(imp_events sess-import-otel | jq length)" == "$(jq length <<<"$ev")" ]] || fail "a retried span duplicated events"

# Claude Code's OTLP logs merge with its transcript (same ids).
logs="$(jq -nc '
  def kv($k; $v): {key: $k, value: {stringValue: $v}};
  {resourceLogs: [{resource: {attributes: [kv("service.name"; "claude-code")]},
    scopeLogs: [{scope: {name: "com.anthropic.claude_code.events"}, logRecords: [
      {timeUnixNano: "1772704800000000000", body: {stringValue: "claude_code.user_prompt"},
       attributes: [kv("event.name"; "user_prompt"), kv("session.id"; "sess-import-otcc"), kv("prompt.id"; "otcc-p1"),
                    {key: "prompt_length", value: {intValue: "17"}}]},
      {timeUnixNano: "1772704801000000000", body: {stringValue: "claude_code.tool_result"},
       attributes: [kv("event.name"; "tool_result"), kv("session.id"; "sess-import-otcc"), kv("tool_name"; "Bash"),
                    kv("tool_use_id"; "toolu_otcc"), kv("success"; "true"), kv("duration_ms"; "250")]},
      {timeUnixNano: "1772704801500000000",
       attributes: [kv("event.name"; "mcp_server_connection"), kv("session.id"; "sess-import-otcc"),
                    kv("server_name"; "tracker-e2e"), kv("server_version"; "2.0.0")]}]}]}]}')"
[[ "$(post /v1/logs "$logs" -H 'Content-Type: application/json')" == 200 ]] || fail "logs POST: $(cat "$E2E_TMP/post.out")"
merged='map(select(.kind == "user_prompt" or .kind == "tool_result"))
    | length == 2 and all(.[]; .sources | index("otlp"))'
wait_for "imp_events sess-import-otcc | jq -e '$merged'" 20 || fail "OTLP logs didn't arrive: $(imp_events sess-import-otcc)"
ev="$(imp_events sess-import-otcc)"
jq -e 'map(select(.kind == "user_prompt")) | length == 1 and (.[0].sources | index("transcript")) and .[0].text == "otel merge prompt"' <<<"$ev" >/dev/null \
    || fail "OTLP prompt didn't merge with the transcript's: $ev"
jq -e '(map(select(.kind == "shell_command"))[0]) as $c | map(select(.kind == "tool_result")) | length == 1
    and .[0].parent_id == $c.id and .[0].duration_ms == 250' <<<"$ev" >/dev/null \
    || fail "OTLP tool_result isn't linked to the transcript's call: $ev"
[[ "$(api /api/v1/sessions/sess-import-otcc | jq -r .agent)" == claude-code ]] || fail "merged session's agent"
api /api/v1/inventory | jq -e '.servers[] | select(.server == "tracker-e2e" and .version == "2.0.0")' >/dev/null \
    || fail "MCP server version not in the inventory"

# A later `helmlock import` reads the same spool: nothing new.
imp_down
hl import
expect_rc 0
expect_contains "$out" "Imported 0 new events"

# A taken port: helmlock says so and runs without the receiver. A fresh port,
# not the one the server above used: that one can linger in TIME_WAIT, where a
# plain bind fails (so the blocker would die silently) while helmlock's bind,
# which sets SO_REUSEADDR like every Rust listener on Unix, succeeds. The
# blocker sets SO_REUSEADDR too and writes a file once it is listening;
# helmlock's bind still fails against a socket that is listening.
port="$(free_port)"
blocker_ready="$E2E_TMP/otlp-blocker.ready"
rm -f "$blocker_ready"
python3 -c 'import socket,sys,time
s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("127.0.0.1",int(sys.argv[1])));s.listen()
open(sys.argv[2],"w").close();time.sleep(60)' "$port" "$blocker_ready" &
blocker=$!
wait_for "[[ -f '$blocker_ready' ]]" 10 || fail "the port blocker didn't start listening on $port"
kill -0 "$blocker" 2>/dev/null || fail "the port blocker exited"
IMP_PORT2="$(free_port)"
: >"$E2E_TMP/up2.log"
"$HELMLOCK_BIN" up --port "$IMP_PORT2" --no-open --otlp-port "$port" >"$E2E_TMP/up2.log" 2>&1 &
up2=$!
wait_for "grep -q 'auth?t=' '$E2E_TMP/up2.log'" 30 || fail "up didn't start with the OTLP port taken: $(cat "$E2E_TMP/up2.log")"
grep -qi "$port" "$E2E_TMP/up2.log" || fail "up didn't mention the taken port: $(cat "$E2E_TMP/up2.log")"
expect_not_contains "$(cat "$E2E_TMP/up2.log")" "Receiving OpenTelemetry"
kill "$up2" "$blocker" 2>/dev/null
wait "$up2" "$blocker" 2>/dev/null

# --no-otlp: nothing listens.
imp_up --no-otlp || {
    e2e_done
    exit 1
}
expect_not_contains "$(cat "$E2E_TMP/up.log")" "Receiving OpenTelemetry"
curl -s -o /dev/null --max-time 2 -X POST "$IMP_OTLP/v1/traces" -H 'Content-Type: application/json' -d '{}' \
    && fail "--no-otlp still receives"
imp_down

e2e_done
