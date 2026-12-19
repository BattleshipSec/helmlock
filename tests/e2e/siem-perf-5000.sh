#!/usr/bin/env bash
# helmlock at scale on a synthetic history: 5,000 sessions generated at
# runtime (crates/cli/examples/gen_history.rs: made-up projects and ids),
# then the first import, a second import with nothing new, and the p50/p95
# latency of the API endpoints the UI loads (session list, search,
# overview, risks). Prints the measured numbers; asserts only generous
# thresholds (shared CI machines, debug builds).
#
#   HELMLOCK_PERF_SESSIONS   sessions to generate (5000)
#   HELMLOCK_PERF_MAX_IMPORT_S, HELMLOCK_PERF_MAX_P95_MS   thresholds
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
e2e_setup

SESSIONS="${HELMLOCK_PERF_SESSIONS:-5000}"
MAX_IMPORT_S="${HELMLOCK_PERF_MAX_IMPORT_S:-900}"
MAX_P95_MS="${HELMLOCK_PERF_MAX_P95_MS:-3000}"

# The generator: next to the binary's target dir, built if missing.
gen="$(dirname "$HELMLOCK_BIN")/examples/gen_history"
if [[ ! -x "$gen" ]]; then
    (cd "$E2E_ROOT" && cargo build -q -p helmlock --example gen_history) || {
        fail "couldn't build the gen_history example"
        e2e_done
    }
    gen="${CARGO_TARGET_DIR:-$E2E_ROOT/target}/debug/examples/gen_history"
fi
"$gen" "$E2E_TMP/projects" --sessions "$SESSIONS" >/dev/null || fail "gen_history failed"

secs() { python3 -I -c 'import time;print(time.monotonic())'; }
t0="$(secs)"
hl import --path "$E2E_TMP/projects"
t1="$(secs)"
expect_rc 0
expect_contains "$out" "$SESSIONS sessions"
import_s="$(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.1f", b - a }')"
hl import --path "$E2E_TMP/projects"
t2="$(secs)"
expect_rc 0
expect_contains "$out" "Imported 0 new events"
reimport_s="$(awk -v a="$t1" -v b="$t2" 'BEGIN { printf "%.1f", b - a }')"

port="$(free_port)"
"$HELMLOCK_BIN" up --no-open --no-otlp --port "$port" >"$E2E_TMP/up.log" 2>&1 &
wait_for "grep -qE 'http://127\.0\.0\.1:$port/auth\?t=' '$E2E_TMP/up.log'" 60 \
    || { fail "helmlock up didn't start: $(tail -5 "$E2E_TMP/up.log")"; e2e_done; }
link="$(grep -oE "http://127\.0\.0\.1:$port/auth\?t=[A-Za-z0-9_-]+" "$E2E_TMP/up.log" | head -1)"
curl -s -o /dev/null -c "$E2E_TMP/jar" "$link"

# The data is all there through the API.
total="$(curl -s -b "$E2E_TMP/jar" "http://127.0.0.1:$port/api/v1/sessions?limit=10000" \
    | python3 -I -c 'import json,sys;d=json.load(sys.stdin);s=d if isinstance(d,list) else d.get("sessions",d.get("items",[]));print(len(s))')"
[[ "$total" == "$SESSIONS" ]] || fail "the session list has $total sessions, expected $SESSIONS"
hits="$(curl -s -b "$E2E_TMP/jar" "http://127.0.0.1:$port/api/v1/search?q=cargo" | head -c 200)"
expect_contains "$hits" "gen-"

printf '\n%s synthetic sessions: first import %s s, second import (nothing new) %s s\n' "$SESSIONS" "$import_s" "$reimport_s"
awk -v a="$import_s" -v b="$MAX_IMPORT_S" 'BEGIN { exit !(a <= b) }' || fail "import took $import_s s (limit $MAX_IMPORT_S s)"
awk -v a="$reimport_s" 'BEGIN { exit !(a <= 120) }' || fail "a re-import with nothing new took $reimport_s s"

printf '\n| endpoint | p50 ms | p95 ms |\n|---|---|---|\n'
for ep in \
    "/api/v1/sessions" \
    "/api/v1/sessions?limit=10000" \
    "/api/v1/search?q=cargo" \
    "/api/v1/search?q=.env%20risk%3Ahigh" \
    "/api/v1/overview" \
    "/api/v1/risks"; do
    times=()
    for _ in $(seq 1 20); do
        read -r t code < <(curl -s -o /dev/null -b "$E2E_TMP/jar" -w '%{time_total} %{http_code}\n' "http://127.0.0.1:$port$ep")
        [[ "$code" == 200 ]] || { fail "$ep: HTTP $code"; break; }
        times+=("$(awk -v t="$t" 'BEGIN { printf "%.1f", t * 1000 }')")
    done
    read -r p50 p95 < <(printf '%s\n' "${times[@]}" | sort -n | awk '{ v[NR] = $1 } END { printf "%s %s\n", v[int((NR - 1) * 0.5 + 1.5)], v[int((NR - 1) * 0.95 + 1.5)] }')
    printf '| `%s` | %s | %s |\n' "$ep" "$p50" "$p95"
    awk -v a="$p95" -v b="$MAX_P95_MS" 'BEGIN { exit !(a <= b) }' || fail "$ep: p95 $p95 ms (limit $MAX_P95_MS ms)"
done

e2e_done
