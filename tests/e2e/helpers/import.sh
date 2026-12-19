# Helpers for the import-*.sh end-to-end tests: synthetic transcripts in each
# agent's real on-disk format and location (under the temp HOME that
# e2e_setup creates), a running `helmlock up` with a signed-in API client,
# and read-only queries on the store. Source after lib.sh, call after
# e2e_setup. Everything is built at runtime; nothing here is real data.

# ---- Secret-shaped values, built from parts so none is in the repo ----------

# imp_rand N CHARSET: N pseudo-random characters (fixed seed per call site).
imp_rand() {
    python3 -c 'import random,sys;r=random.Random(sys.argv[3]);print("".join(r.choice(sys.argv[2]) for _ in range(int(sys.argv[1]))))' \
        "$1" "$2" "${3:-helmlock-e2e}"
}

# Exports IMP_AWS, IMP_GH, IMP_ANT: one AWS access key id, GitHub token and
# Anthropic key, each matching the redaction patterns.
imp_secrets() {
    local up="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" an="abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    IMP_AWS="AK""IA$(imp_rand 16 "$up" aws)"
    IMP_GH="gh""p_$(imp_rand 36 "$an" gh)"
    IMP_ANT="sk-""ant-api03-$(imp_rand 40 "$an" ant)"
    export IMP_AWS IMP_GH IMP_ANT
}

# ---- Claude Code: ~/.claude/projects/<encoded cwd>/<session>.jsonl ---------

imp_cc_file() { echo "$HELMLOCK_CLAUDE_DIR/projects/-tmp-demo/$1.jsonl"; }

# imp_cc_prompt SID UUID PROMPT_ID TS TEXT
imp_cc_prompt() {
    jq -nc --arg s "$1" --arg u "$2" --arg p "$3" --arg t "$4" --arg x "$5" \
        '{type:"user",uuid:$u,parentUuid:null,sessionId:$s,promptId:$p,timestamp:$t,cwd:"/tmp/demo",gitBranch:"main",version:"2.1.0",isSidechain:false,message:{role:"user",content:$x}}'
}
# imp_cc_text SID UUID TS TEXT
imp_cc_text() {
    jq -nc --arg s "$1" --arg u "$2" --arg t "$3" --arg x "$4" \
        '{type:"assistant",uuid:$u,sessionId:$s,timestamp:$t,cwd:"/tmp/demo",isSidechain:false,message:{id:("msg-"+$u),role:"assistant",model:"claude-sonnet-4-5",content:[{type:"text",text:$x}],usage:{input_tokens:10,output_tokens:5}}}'
}
# imp_cc_bash SID UUID TS TOOL_ID COMMAND
imp_cc_bash() {
    jq -nc --arg s "$1" --arg u "$2" --arg t "$3" --arg id "$4" --arg c "$5" \
        '{type:"assistant",uuid:$u,sessionId:$s,timestamp:$t,cwd:"/tmp/demo",isSidechain:false,message:{id:("msg-"+$u),role:"assistant",model:"claude-sonnet-4-5",content:[{type:"tool_use",id:$id,name:"Bash",input:{command:$c}}],usage:{input_tokens:10,output_tokens:5}}}'
}
# imp_cc_result SID UUID PROMPT_ID TS TOOL_ID OUTPUT
imp_cc_result() {
    jq -nc --arg s "$1" --arg u "$2" --arg p "$3" --arg t "$4" --arg id "$5" --arg o "$6" \
        '{type:"user",uuid:$u,sessionId:$s,promptId:$p,timestamp:$t,cwd:"/tmp/demo",isSidechain:false,message:{role:"user",content:[{type:"tool_result",tool_use_id:$id,content:$o}]},toolUseResult:{stdout:$o,stderr:"",interrupted:false}}'
}

# imp_claude SID [EXTRA]: a whole session (prompt, Bash call, result, reply),
# with EXTRA in the prompt, the command, the output and the reply.
imp_claude() {
    local sid="$1" x="${2:-}" f
    f="$(imp_cc_file "$sid")"
    mkdir -p "$(dirname "$f")"
    {
        imp_cc_prompt "$sid" "$sid-u1" "$sid-p1" 2026-03-01T10:00:00.000Z "Claude prompt marker-cc $x"
        imp_cc_bash "$sid" "$sid-a1" 2026-03-01T10:00:01.000Z "toolu_$sid" "echo marker-cc-cmd $x"
        imp_cc_result "$sid" "$sid-u2" "$sid-p1" 2026-03-01T10:00:02.000Z "toolu_$sid" "marker-cc-out $x"
        imp_cc_text "$sid" "$sid-a2" 2026-03-01T10:00:03.000Z "Claude reply marker-cc-reply $x"
    } >>"$f"
}

# ---- Codex CLI: $CODEX_HOME/sessions/YYYY/MM/DD/rollout-*.jsonl -------------

imp_codex_file() { echo "$CODEX_HOME/sessions/2026/03/02/rollout-2026-03-02T10-00-00-$1.jsonl"; }

# imp_codex SID [EXTRA]
imp_codex() {
    local sid="$1" x="${2:-}" f args out
    f="$(imp_codex_file "$sid")"
    mkdir -p "$(dirname "$f")"
    args="$(jq -nc --arg c "echo marker-cx-cmd $x" '{command:["bash","-lc",$c],workdir:"/tmp/demo"}')"
    out="$(jq -nc --arg o "marker-cx-out $x" '{output:$o,metadata:{exit_code:3,duration_seconds:1.5}}')"
    {
        jq -nc --arg s "$sid" '{timestamp:"2026-03-02T10:00:00.000Z",type:"session_meta",payload:{id:$s,timestamp:"2026-03-02T10:00:00.000Z",cwd:"/tmp/demo",cli_version:"0.150.0",git:{branch:"main"}}}'
        jq -nc '{timestamp:"2026-03-02T10:00:00.100Z",type:"turn_context",payload:{cwd:"/tmp/demo",model:"gpt-5-codex"}}'
        jq -nc '{timestamp:"2026-03-02T10:00:00.200Z",type:"response_item",payload:{type:"message",role:"user",content:[{type:"input_text",text:"<environment_context>injected-env-context</environment_context>"}]}}'
        jq -nc --arg x "Codex prompt marker-cx $x" '{timestamp:"2026-03-02T10:00:01.000Z",type:"event_msg",payload:{type:"user_message",message:$x}}'
        jq -nc --arg x "Codex reasoning marker-cx-think $x" '{timestamp:"2026-03-02T10:00:02.000Z",type:"response_item",payload:{type:"reasoning",summary:[{type:"summary_text",text:$x}]}}'
        jq -nc --arg a "$args" --arg id "call_$sid" '{timestamp:"2026-03-02T10:00:03.000Z",type:"response_item",payload:{type:"function_call",name:"shell",arguments:$a,call_id:$id}}'
        jq -nc --arg o "$out" --arg id "call_$sid" '{timestamp:"2026-03-02T10:00:05.000Z",type:"response_item",payload:{type:"function_call_output",call_id:$id,output:$o}}'
        jq -nc --arg x "Codex reply marker-cx-reply $x" '{timestamp:"2026-03-02T10:00:06.000Z",type:"response_item",payload:{type:"message",role:"assistant",content:[{type:"output_text",text:$x}]}}'
    } >>"$f"
}

# ---- Gemini CLI: $GEMINI_CLI_HOME/.gemini/tmp/<hash>/chats/session-*.jsonl --

imp_gemini_dir() { echo "$GEMINI_CLI_HOME/.gemini/tmp/$1/chats"; }

# imp_gemini SID [EXTRA]: the JSONL format, the tool call written twice (as
# it starts, then with its result).
imp_gemini() {
    local sid="$1" x="${2:-}" d f
    d="$(imp_gemini_dir hash-"$sid")"
    mkdir -p "$d"
    f="$d/session-2026-03-03T10-00-$sid.jsonl"
    local call args
    args="$(jq -nc --arg c "echo marker-gm-cmd $x" '{command:$c}')"
    {
        jq -nc --arg s "$sid" '{type:"session_metadata",sessionId:$s,projectHash:("hash-"+$s),startTime:"2026-03-03T10:00:00.000Z"}'
        jq -nc --arg x "Gemini prompt marker-gm $x" '{id:"m1",timestamp:"2026-03-03T10:00:01.000Z",type:"user",content:[{text:$x}]}'
        call='{id:"tc1",name:"run_shell_command",args:($a|fromjson),status:"executing",timestamp:"2026-03-03T10:00:02.500Z"}'
        jq -nc --arg a "$args" --arg x "Gemini reply marker-gm-reply $x" \
            "{id:\"m2\",timestamp:\"2026-03-03T10:00:02.000Z\",type:\"gemini\",content:\$x,model:\"gemini-2.5-pro\",toolCalls:[$call],tokens:{input:100,output:20,cached:0}}"
        jq -nc --arg a "$args" --arg x "Gemini reply marker-gm-reply $x" --arg o "marker-gm-out $x" \
            '{id:"m2",timestamp:"2026-03-03T10:00:02.000Z",type:"gemini",content:$x,model:"gemini-2.5-pro",toolCalls:[{id:"tc1",name:"run_shell_command",args:($a|fromjson),status:"success",timestamp:"2026-03-03T10:00:02.500Z",result:[{functionResponse:{id:"tc1",name:"run_shell_command",response:{output:$o}}}]}],tokens:{input:100,output:20,cached:0}}'
    } >>"$f"
}

# imp_gemini_legacy SID: the older single-document session-*.json format.
imp_gemini_legacy() {
    local sid="$1" d
    d="$(imp_gemini_dir legacy-"$sid")"
    mkdir -p "$d"
    jq -nc --arg s "$sid" '{sessionId:$s,projectHash:("legacy-"+$s),startTime:"2026-03-03T09:00:00.000Z",lastUpdated:"2026-03-03T09:05:00.000Z",messages:[
        {id:"l1",timestamp:"2026-03-03T09:00:01.000Z",type:"user",content:"Gemini legacy prompt marker-gl"},
        {id:"l2",timestamp:"2026-03-03T09:00:02.000Z",type:"gemini",content:"Done.",toolCalls:[{id:"tl1",name:"web_fetch",args:{prompt:"Summarize https://notes.example.test/v2"},status:"success",resultDisplay:"marker-gl-out"}]}]}' \
        >"$d/session-2026-03-03T09-00-$sid.json"
}

# ---- Cursor CLI: $CURSOR_CONFIG_DIR/projects/<p>/agent-transcripts/<id>/<id>.jsonl

imp_cursor_file() { echo "$CURSOR_CONFIG_DIR/projects/-tmp-demo/agent-transcripts/$1/$1.jsonl"; }

# imp_cursor SID [EXTRA]
imp_cursor() {
    local sid="$1" x="${2:-}" f
    f="$(imp_cursor_file "$sid")"
    mkdir -p "$(dirname "$f")"
    {
        jq -nc --arg x "Tuesday, Mar 3, 2026, 9:00 AM (UTC)
<user_query>
Cursor prompt marker-cu $x
</user_query>" '{role:"user",message:{content:[{type:"text",text:$x}]}}'
        jq -nc --arg x "Cursor reply marker-cu-reply $x" --arg c "echo marker-cu-cmd $x" \
            '{role:"assistant",message:{content:[{type:"text",text:$x},{type:"tool_use",name:"Shell",input:{command:$c,working_directory:"/tmp/demo"}}]}}'
        echo '{"type":"turn_ended"}'
    } >>"$f"
}

# ---- Cursor IDE: <User dir>/globalStorage/state.vscdb (SQLite) -------------

# imp_cursor_ide CID [EXTRA]: one chat with a user bubble and an assistant
# bubble that ran a terminal command (with its result).
imp_cursor_ide() {
    local d="$HELMLOCK_CURSOR_USER_DIR/globalStorage"
    mkdir -p "$d"
    python3 - "$d/state.vscdb" "$1" "${2:-}" <<'PY'
import json, sqlite3, sys
db, cid, x = sys.argv[1], sys.argv[2], sys.argv[3]
c = sqlite3.connect(db)
c.execute("CREATE TABLE IF NOT EXISTS cursorDiskKV (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)")
t0 = 1772618400000  # 2026-03-04T10:00:00Z
c.execute("INSERT INTO cursorDiskKV VALUES (?, ?)", (f"composerData:{cid}", json.dumps({
    "composerId": cid, "name": "Cursor IDE chat marker-ci-title", "createdAt": t0,
    "lastUpdatedAt": t0 + 5000,
    "fullConversationHeadersOnly": [{"bubbleId": "b1", "type": 1}, {"bubbleId": "b2", "type": 2}]})))
c.execute("INSERT INTO cursorDiskKV VALUES (?, ?)", (f"bubbleId:{cid}:b1", json.dumps({
    "bubbleId": "b1", "type": 1, "text": f"Cursor IDE prompt marker-ci {x}", "createdAt": t0 + 1000,
    "workspaceProjectDir": "/tmp/demo"})))
c.execute("INSERT INTO cursorDiskKV VALUES (?, ?)", (f"bubbleId:{cid}:b2", json.dumps({
    "bubbleId": "b2", "type": 2, "text": f"Cursor IDE reply marker-ci-reply {x}", "createdAt": t0 + 2000,
    "thinking": {"text": "Cursor IDE thinking marker-ci-think"},
    "toolFormerData": {"name": "run_terminal_cmd", "toolCallId": f"tc-{cid}", "status": "completed",
        "rawArgs": json.dumps({"command": f"echo marker-ci-cmd {x}"}),
        "result": json.dumps({"output": f"marker-ci-out {x}"})}})))
c.commit()
c.close()
PY
}

# ---- Hooks: the real `helmlock hook` entry point -----------------------------

# imp_hook AGENT JSON: pipe one payload into `helmlock hook --agent AGENT`.
imp_hook() {
    printf '%s' "$2" | "$HELMLOCK_BIN" hook --agent "$1" >/dev/null 2>>"$E2E_TMP/hook.err"
}

# imp_copilot SID [EXTRA]: a Copilot CLI session as its hooks report it.
imp_copilot() {
    local sid="$1" x="${2:-}"
    imp_hook copilot-cli "$(jq -nc --arg s "$sid" --arg x "Copilot prompt marker-co $x" \
        '{session_id:$s,hook_event_name:"UserPromptSubmit",cwd:"/tmp/demo",prompt:$x}')"
    imp_hook copilot-cli "$(jq -nc --arg s "$sid" --arg c "echo marker-co-cmd $x" \
        '{session_id:$s,hook_event_name:"PreToolUse",cwd:"/tmp/demo",tool_name:"Bash",tool_use_id:("co-"+$s),tool_input:{command:$c}}')"
    imp_hook copilot-cli "$(jq -nc --arg s "$sid" --arg c "echo marker-co-cmd $x" --arg o "marker-co-out $x" \
        '{session_id:$s,hook_event_name:"PostToolUse",cwd:"/tmp/demo",tool_name:"Bash",tool_use_id:("co-"+$s),tool_input:{command:$c},tool_response:{stdout:$o,stderr:"",interrupted:false}}')"
}

# ---- OTLP/JSON request bodies -----------------------------------------------

# imp_otlp_tool_span SID TRACE SPAN CALL_ID COMMAND RESULT: one GenAI
# execute_tool span from an SDK agent.
imp_otlp_tool_span() {
    jq -nc --arg s "$1" --arg tr "$2" --arg sp "$3" --arg id "$4" --arg c "$5" --arg o "$6" '
      def kv($k; $v): {key: $k, value: {stringValue: $v}};
      {resourceSpans: [{resource: {attributes: [kv("service.name"; "sdk-agent-e2e")]},
        scopeSpans: [{scope: {name: "e2e"}, spans: [{
          traceId: $tr, spanId: $sp, name: "execute_tool run_command",
          startTimeUnixNano: "1772704800000000000", endTimeUnixNano: "1772704801500000000",
          attributes: [kv("gen_ai.operation.name"; "execute_tool"), kv("gen_ai.conversation.id"; $s),
            kv("gen_ai.tool.name"; "run_command"), kv("gen_ai.tool.call.id"; $id),
            kv("gen_ai.tool.description"; "Runs a shell command"),
            kv("gen_ai.tool.call.arguments"; ({command: $c} | tojson)),
            kv("gen_ai.tool.call.result"; $o)]}]}]}]}'
}

# ---- A running server ---------------------------------------------------------

# imp_up [extra args…]: start `helmlock up` on free ports, sign in.
# Sets IMP_BASE, IMP_OTLP, IMP_PID; the cookie jar is $E2E_TMP/jar.
imp_up() {
    IMP_PORT="$(free_port)"
    IMP_OTLP_PORT="$(free_port)"
    : >"$E2E_TMP/up.log"
    "$HELMLOCK_BIN" up --port "$IMP_PORT" --no-open --otlp-port "$IMP_OTLP_PORT" "$@" >>"$E2E_TMP/up.log" 2>&1 &
    IMP_PID=$!
    IMP_BASE="http://127.0.0.1:$IMP_PORT"
    IMP_OTLP="http://127.0.0.1:$IMP_OTLP_PORT"
    wait_for "grep -q 'auth?t=' '$E2E_TMP/up.log'" 60 || {
        fail "helmlock up didn't start: $(cat "$E2E_TMP/up.log")"
        return 1
    }
    local link
    link="$(grep -o "http://127.0.0.1:$IMP_PORT/auth?t=[0-9a-f]*" "$E2E_TMP/up.log" | head -1)"
    curl -s -o /dev/null -c "$E2E_TMP/jar" "$link"
}

imp_down() {
    [[ -n "${IMP_PID:-}" ]] || return 0
    kill "$IMP_PID" 2>/dev/null
    wait "$IMP_PID" 2>/dev/null
    IMP_PID=""
}

# api PATH: GET with the session cookie; body on stdout.
api() { curl -s -b "$E2E_TMP/jar" "$IMP_BASE$1"; }
# api_code PATH: the HTTP status only.
api_code() { curl -s -o /dev/null -w '%{http_code}' -b "$E2E_TMP/jar" "$IMP_BASE$1"; }

# Events of a session as JSON (empty array when none).
imp_events() { api "/api/v1/sessions/$1/events" | jq -c '.events // []'; }

# ---- The store (read-only) ----------------------------------------------------

# imp_db SQL: rows as tab-separated lines.
imp_db() {
    python3 - "$HELMLOCK_DATA_DIR/helmlock.db" "$1" <<'PY'
import sqlite3, sys
c = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
for row in c.execute(sys.argv[2]):
    print("\t".join("" if v is None else str(v) for v in row))
PY
}

# imp_db_dump: every text value of every table (FTS shadow tables included)
# except `blobs`, which holds the raw source records by design.
imp_db_dump() {
    python3 - "$HELMLOCK_DATA_DIR/helmlock.db" <<'PY'
import sqlite3, sys
c = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
names = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
for t in names:
    if t == "blobs":
        continue
    try:
        rows = c.execute(f'SELECT * FROM "{t}"').fetchall()
    except sqlite3.Error:
        continue  # virtual tables with no direct reads
    for row in rows:
        for v in row:
            if isinstance(v, bytes):
                v = v.decode("utf-8", "replace")
            if v is not None:
                print(f"{t}\t{v}")
PY
}
