#!/usr/bin/env bash
# Helpers for the team-server end-to-end tests (tests/e2e/team-*.sh).
# Source after lib.sh and e2e_setup.
#
# They need a Postgres the tests may create schemas and roles in:
# HELMLOCK_E2E_PG_URL or HELMLOCK_TEST_PG_URL (libpq format, as the cargo
# Postgres suites use). Without one, every team test skips. The database
# is shared between runs, so every name a test creates carries a per-run
# tag, and each run uses its own fresh master key.

TEAM_PW="a long enough password"

# Skip (exit 0) unless a Postgres URL and the tools are available.
team_require() {
    TEAM_PG_URL="${HELMLOCK_E2E_PG_URL:-${HELMLOCK_TEST_PG_URL:-}}"
    if [[ -z "$TEAM_PG_URL" ]]; then
        echo "skip: $E2E_NAME needs Postgres (set HELMLOCK_E2E_PG_URL or HELMLOCK_TEST_PG_URL)"
        exit 0
    fi
    local t
    for t in curl jq "$@"; do
        if ! command -v "$t" >/dev/null 2>&1; then
            echo "skip: $E2E_NAME needs $t"
            exit 0
        fi
    done
    # A tag unique to this run: org ids allow a-z, 0-9 and _ (40 max).
    TEAM_TAG="$(date +%s)$$$RANDOM"
    TEAM_TAG="${TEAM_TAG:0:20}"
    TEAM_ORGS=()
    trap 'team_cleanup; e2e_teardown' EXIT
}

# Drop what this run created (best effort, needs psql): the database is
# shared between runs. Stops the server first. E2E_KEEP keeps everything.
team_cleanup() {
    [[ -n "${TEAM_PID:-}" ]] && kill "$TEAM_PID" 2>/dev/null && wait "$TEAM_PID" 2>/dev/null
    [[ -n "${E2E_KEEP:-}" ]] && return
    command -v psql >/dev/null 2>&1 || return
    local o sql=""
    for o in "${TEAM_ORGS[@]}"; do
        sql+="DROP SCHEMA IF EXISTS \"org_$o\" CASCADE; DROP ROLE IF EXISTS \"glassbox_org_$o\";"
        sql+="DELETE FROM glassbox_control.orgs WHERE id = '$o';"
    done
    sql+="DELETE FROM glassbox_control.users WHERE email LIKE '%-$TEAM_TAG@example.test';"
    team_psql -c "$sql" >/dev/null 2>&1
}

# psql against the team database.
team_psql() { psql "$TEAM_PG_URL" -XAtq -v ON_ERROR_STOP=1 "$@"; }

# `helmlock server …` against the test database with this run's key.
hls() {
    out="$(HELMLOCK_DATABASE_URL="$TEAM_PG_URL" HELMLOCK_MASTER_KEY_FILE="$TEAM_KEY" \
        "$HELMLOCK_BIN" server "$@" 2>&1)"
    rc=$?
}

# The same, with standard input from $1.
hls_in() {
    local input="$1"
    shift
    out="$(printf '%s\n' "$input" | HELMLOCK_DATABASE_URL="$TEAM_PG_URL" \
        HELMLOCK_MASTER_KEY_FILE="$TEAM_KEY" "$HELMLOCK_BIN" server "$@" 2>&1)"
    rc=$?
}

# A master key for this run (outside any data directory).
team_key() {
    TEAM_KEY="$E2E_TMP/master.key"
    "$HELMLOCK_BIN" server init-key "$TEAM_KEY" >/dev/null || {
        echo "e2e: init-key failed" >&2
        exit 2
    }
}

# Start `helmlock server run` on a free port: sets TEAM_URL and TEAM_PID.
# Extra arguments go to `server run`.
team_server_start() {
    [[ -n "${TEAM_KEY:-}" ]] || team_key
    local port
    port="$(free_port)"
    TEAM_URL="http://127.0.0.1:$port"
    HELMLOCK_DATABASE_URL="$TEAM_PG_URL" HELMLOCK_MASTER_KEY_FILE="$TEAM_KEY" HELMLOCK_LOG=warn \
        "$HELMLOCK_BIN" server run --listen "127.0.0.1:$port" --public-url "$TEAM_URL" "$@" \
        >"$E2E_TMP/server.log" 2>&1 &
    TEAM_PID=$!
    # Any answer will do (the API needs a sign-in in team mode).
    if ! wait_for "[[ \$(curl -s -o /dev/null -w '%{http_code}' '$TEAM_URL/api/v1/meta') != 000 ]]" 30; then
        echo "e2e: the team server didn't start:" >&2
        cat "$E2E_TMP/server.log" >&2
        exit 2
    fi
}

# An organization with this run's tag: TEAM_ORG.
team_org() {
    TEAM_ORG="e2e_${1:-org}_$TEAM_TAG"
    TEAM_ORGS+=("$TEAM_ORG")
    hls add-org "$TEAM_ORG" --name "E2E ${1:-org}"
    [[ "$rc" == 0 ]] || { echo "e2e: add-org: $out" >&2; exit 2; }
}

# team_user NAME ROLE [ORG]: a user NAME-<tag>@example.test in the org.
team_email() { echo "$1-$TEAM_TAG@example.test"; }
team_user() {
    local email
    email="$(team_email "$1")"
    hls_in "$TEAM_PW" add-user --email "$email" --name "$1"
    [[ "$rc" == 0 ]] || { echo "e2e: add-user: $out" >&2; exit 2; }
    hls add-member --org "${3:-$TEAM_ORG}" --email "$email" --role "$2"
    [[ "$rc" == 0 ]] || { echo "e2e: add-member: $out" >&2; exit 2; }
}

# team_signin NAME: a cookie jar at $E2E_TMP/NAME.jar (the org is selected
# when the user has exactly one).
team_signin() {
    curl -fsS -c "$E2E_TMP/$1.jar" -H "Origin: $TEAM_URL" -H 'Content-Type: application/json' \
        -d "{\"email\":\"$(team_email "$1")\",\"password\":\"$TEAM_PW\"}" \
        "$TEAM_URL/api/v1/login" >/dev/null
}

# team_get NAME PATH: GET as a signed-in user; body in $out, status in $code.
team_get() {
    out="$(curl -sS -b "$E2E_TMP/$1.jar" -w '\n%{http_code}' "$TEAM_URL$2")"
    code="${out##*$'\n'}"
    out="${out%$'\n'*}"
}

# team_post NAME PATH JSON: POST as a signed-in user (same origin).
team_post() {
    out="$(curl -sS -b "$E2E_TMP/$1.jar" -H "Origin: $TEAM_URL" -H 'Content-Type: application/json' \
        -w '\n%{http_code}' -d "$3" "$TEAM_URL$2")"
    code="${out##*$'\n'}"
    out="${out%$'\n'*}"
}

# The environment of laptop NAME: its own data dir and empty agent dirs.
# Usage: laptop NAME helmlock-args... (output in $out, exit code in $rc).
laptop_env() {
    local l="$E2E_TMP/laptops/$1"
    mkdir -p "$l/home"
    LAPTOP_ENV=(HOME="$l/home" HELMLOCK_DATA_DIR="$l/data" HELMLOCK_LOG=error
        HELMLOCK_CLAUDE_DIR="$l/home/.claude" CODEX_HOME="$l/home/.codex"
        GEMINI_CLI_HOME="$l/home" CURSOR_CONFIG_DIR="$l/home/.cursor"
        COPILOT_HOME="$l/home/.copilot" HELMLOCK_CURSOR_USER_DIR="$l/home/.cursor-user"
        CLAUDE_CONFIG_DIR="$l/home/.claude")
}
laptop() {
    local name="$1"
    shift
    laptop_env "$name"
    out="$(env "${LAPTOP_ENV[@]}" "$HELMLOCK_BIN" "$@" 2>&1)"
    rc=$?
}
laptop_data() { echo "$E2E_TMP/laptops/$1/data"; }

# team_login_start LAPTOP [NAME]: start `helmlock login` on the laptop in
# the background (with --name NAME if given). Sets LOGIN_PID, LOGIN_LOG and
# LOGIN_CODE (the code a person confirms), or fails.
team_login_start() {
    local lap="$1" _
    laptop_env "$lap"
    LOGIN_LOG="$E2E_TMP/laptops/$lap/login.out"
    local name=()
    [[ $# -ge 2 ]] && name=(--name "$2")
    env "${LAPTOP_ENV[@]}" "$HELMLOCK_BIN" login "${LOGIN_URL:-$TEAM_URL}" "${name[@]}" >"$LOGIN_LOG" 2>&1 &
    LOGIN_PID=$!
    LOGIN_CODE=""
    for _ in $(seq 1 100); do
        LOGIN_CODE="$(sed -n 's/.*confirm the code \([A-Z]\{4\}-[A-Z]\{4\}\).*/\1/p' "$LOGIN_LOG")"
        [[ -n "$LOGIN_CODE" ]] && return 0
        sleep 0.1
    done
    kill "$LOGIN_PID" 2>/dev/null
    fail "login printed no code: $(cat "$LOGIN_LOG")"
    return 1
}

# team_login LAPTOP USER: `helmlock login` on the laptop, approved in the
# browser by USER (signed in) through the endpoint the /device page uses.
team_login() {
    team_login_start "$1" "$1 laptop" || return 1
    team_signin "$2"
    team_post "$2" /api/v1/device/approve "{\"user_code\":\"$LOGIN_CODE\",\"approve\":true}"
    [[ "$code" == 204 ]] || fail "approving the device: HTTP $code $out"
    if ! wait "$LOGIN_PID"; then
        fail "login failed: $(cat "$LOGIN_LOG")"
        return 1
    fi
}

# A synthetic Claude Code transcript for laptop LAPTOP: session SID in
# project directory CWD, a first prompt PROMPT, then CALLS Bash tool calls
# running COMMAND whose output is OUTPUT (both get " #<n>" appended).
# COMMAND and OUTPUT may instead list one call each, separated by the
# ASCII unit separator ($'\x1f'), in which case CALLS is ignored.
# Usage: laptop_transcript LAPTOP SID CWD PROMPT COMMAND OUTPUT [CALLS]
laptop_transcript() {
    local dir="$E2E_TMP/laptops/$1/home/.claude/projects/-e2e-$2"
    mkdir -p "$dir"
    python3 -I - "$2" "$3" "$4" "$5" "$6" "${7:-1}" >"$dir/$2.jsonl" <<'PY'
import json, sys
sid, cwd, prompt, cmd, output, calls = sys.argv[1:7]
calls = int(calls)
t = 0
def rec(kind, uuid, **kw):
    global t
    t += 1
    base = {"type": kind, "uuid": f"{sid}-{uuid}", "sessionId": sid,
            "timestamp": "2026-01-10T08:%02d:%02dZ" % (t // 60 % 60, t % 60),
            "cwd": cwd, "gitBranch": "main", "version": "2.1.0",
            "userType": "external", "isSidechain": False}
    base.update(kw)
    print(json.dumps(base))
rec("user", "u0", message={"role": "user", "content": prompt})
if "\x1f" in cmd:
    pairs = list(zip(cmd.split("\x1f"), output.split("\x1f")))
else:
    pairs = [(cmd, output)] * calls
for i, (c, o) in enumerate(pairs):
    c, o, tu = f"{c} #{i}", f"{o} #{i}", f"tu-{sid}-{i}"
    rec("assistant", f"a{i}", message={"id": f"msg-{sid}-{i}", "role": "assistant",
        "model": "claude-opus-4-1",
        "content": [{"type": "tool_use", "id": tu, "name": "Bash", "input": {"command": c}}],
        "usage": {"input_tokens": 10, "output_tokens": 5}})
    rec("user", f"r{i}", message={"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": tu, "content": o}]},
        toolUseResult={"stdout": o, "stderr": "", "interrupted": False})
PY
}

# A loopback proxy in front of the team server, for faults a real network
# has: team_proxy_start sets PROXY_URL. Its behaviour is read from
# $E2E_TMP/proxy.json on every request:
#   {"sync_pass": N}    forward N more POST /api/v1/sync, then answer 503
#   {"sync_drop": N}    forward N more, but answer the laptop 502 (lost reply)
#   {"policy": "FILE"}  answer GET /api/v1/policy with FILE's bytes
#   {"paths": {"/api/…": "FILE"}}  answer GETs of those paths with FILE's bytes
# Absent keys forward everything. $E2E_TMP/proxy.log lists each sync
# request as "<forwarded|refused|dropped> <bytes>".
team_proxy_start() {
    local port
    port="$(free_port)"
    PROXY_URL="http://127.0.0.1:$port"
    echo '{}' >"$E2E_TMP/proxy.json"
    : >"$E2E_TMP/proxy.log"
    python3 -I - "$port" "$TEAM_URL" "$E2E_TMP/proxy.json" "$E2E_TMP/proxy.log" \
        >"$E2E_TMP/proxy.out" 2>&1 <<'PY' &
import http.server, json, sys, threading, urllib.error, urllib.request
port, upstream, conf_path, log_path = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
lock = threading.Lock()

def conf():
    with open(conf_path) as f:
        return json.load(f)

def save(c):
    with open(conf_path, "w") as f:
        json.dump(c, f)

def log(line):
    with open(log_path, "a") as f:
        f.write(line + "\n")

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, status, body=b"", ctype="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def forward(self, body):
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() in ("authorization", "content-type", "origin")}
        req = urllib.request.Request(upstream + self.path, data=body,
                                     method=self.command, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.status, r.read(), r.headers.get("Content-Type", "")
        except urllib.error.HTTPError as e:
            return e.code, e.read(), e.headers.get("Content-Type", "")

    def handle_one(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else None
        with lock:
            c = conf()
            if self.command == "GET" and self.path == "/api/v1/policy" and c.get("policy"):
                with open(c["policy"], "rb") as f:
                    return self.reply(200, f.read())
            if self.command == "GET" and self.path in c.get("paths", {}):
                with open(c["paths"][self.path], "rb") as f:
                    return self.reply(200, f.read())
            action = "forwarded"
            if self.command == "POST" and self.path == "/api/v1/sync":
                if "sync_pass" in c:
                    if c["sync_pass"] <= 0:
                        action = "refused"
                    else:
                        c["sync_pass"] -= 1
                        save(c)
                elif "sync_drop" in c and c["sync_drop"] > 0:
                    c["sync_drop"] -= 1
                    save(c)
                    action = "dropped"
                log(f"{action} {n}")
        if action == "refused":
            return self.reply(503, b'{"error":"unavailable"}')
        status, data, ctype = self.forward(body)
        if action == "dropped":
            return self.reply(502, b'{"error":"bad gateway"}')
        self.reply(status, data, ctype or "application/json")

    do_GET = do_POST = handle_one

http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
PY
    PROXY_PID=$!
    if ! wait_for "[[ \$(curl -s -o /dev/null -w '%{http_code}' '$PROXY_URL/api/v1/meta') != 000 ]]" 15; then
        echo "e2e: the proxy didn't start: $(cat "$E2E_TMP/proxy.out")" >&2
        exit 2
    fi
}

# A loopback receiver for alerts and exports: team_receiver_start sets
# RECV_URL. Every request is appended to $E2E_TMP/received.jsonl as
# {path, headers, body}. /fail answers 500, /redirect answers 302 to
# /redirected; anything else 200.
team_receiver_start() {
    local port
    port="$(free_port)"
    RECV_URL="http://127.0.0.1:$port"
    : >"$E2E_TMP/received.jsonl"
    python3 -I - "$port" "$E2E_TMP/received.jsonl" >"$E2E_TMP/receiver.out" 2>&1 <<'PY' &
import http.server, json, sys, threading
port, path = int(sys.argv[1]), sys.argv[2]
lock = threading.Lock()

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace")
        with lock, open(path, "a") as f:
            f.write(json.dumps({"path": self.path, "body": body,
                                "headers": {k.lower(): v for k, v in self.headers.items()}}) + "\n")
        if self.path.startswith("/fail"):
            self.send_response(500)
        elif self.path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", "/redirected")
        else:
            self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
PY
    if ! wait_for "[[ \$(curl -s -o /dev/null -w '%{http_code}' '$RECV_URL/') != 000 ]]" 15; then
        echo "e2e: the receiver didn't start: $(cat "$E2E_TMP/receiver.out")" >&2
        exit 2
    fi
}

# received PATH-PREFIX: the requests received there, as JSON lines.
received() { jq -c --arg p "$1" 'select(.path | startswith($p))' "$E2E_TMP/received.jsonl"; }
