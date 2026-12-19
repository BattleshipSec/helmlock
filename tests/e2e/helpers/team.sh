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
    env "${LAPTOP_ENV[@]}" "$HELMLOCK_BIN" login "$TEAM_URL" "${name[@]}" >"$LOGIN_LOG" 2>&1 &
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
# project directory CWD whose one tool call prints OUTPUT.
# Usage: laptop_transcript LAPTOP SID CWD OUTPUT [COMMAND]
laptop_transcript() {
    local lap="$1" sid="$2" cwd="$3" output="$4" cmd="${5:-cat config.txt}"
    local dir="$E2E_TMP/laptops/$lap/home/.claude/projects/-e2e-$sid"
    mkdir -p "$dir"
    jq -cn --arg sid "$sid" --arg cwd "$cwd" --arg cmd "$cmd" --arg output "$output" '
      def base(t; u): {uuid: u, sessionId: $sid, timestamp: t, cwd: $cwd,
        gitBranch: "main", version: "2.1.0", userType: "external", isSidechain: false};
      base("2026-01-10T08:00:00Z"; "\($sid)-u1") + {type: "user",
        message: {role: "user", content: "Show the configuration."}},
      base("2026-01-10T08:00:01Z"; "\($sid)-a1") + {type: "assistant",
        message: {id: "msg-\($sid)", role: "assistant", model: "claude-opus-4-1",
          content: [{type: "tool_use", id: "tu-\($sid)", name: "Bash", input: {command: $cmd}}],
          usage: {input_tokens: 10, output_tokens: 5}}},
      base("2026-01-10T08:00:02Z"; "\($sid)-u2") + {type: "user",
        message: {role: "user", content: [{type: "tool_result", tool_use_id: "tu-\($sid)",
          content: $output}]},
        toolUseResult: {stdout: $output, stderr: "", interrupted: false}}
    ' >"$dir/$sid.jsonl"
}
