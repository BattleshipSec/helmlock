#!/usr/bin/env bash
# helmlock at scale: 5,000 synthetic sessions (crates/cli/examples/gen_history.rs:
# made-up projects and ids, spread over the last 90 days), release build.
#
# Import and UI: the first import, a second one with nothing new, every
# session and search hit through the API, and the p50/p95 latency of the
# endpoints the UI loads (session list, search, overview, risks).
#
# SIEM export (docs/siem.md), by `sinks flush` to five sinks:
#   collector       OCSF over HTTP to a mock, every event type, no bounds;
#   file            OCSF to a file, the default types, no bounds;
#   bounded         OCSF over HTTP with the default bounds (low, 7 days);
#   actions-recent  actions with the default bounds;
#   actions-half    actions with max_backlog at half of them.
# Every event exactly once and nothing else, batches at most 1 MB as sent,
# the age bound drops exactly the events older than 7 days, the count bound
# keeps the newest, drops are recorded, a second flush sends nothing,
# `sinks list` stays quick, and with `helmlock up` running a new decision
# reaches the collector within seconds ("delivers every few seconds").
#
# Prints the measured numbers; thresholds are generous (a shared 4-core
# box), to catch quadratic work or a stall rather than to benchmark.
#   HELMLOCK_PERF_SESSIONS   sessions to generate (5000)
#   HELMLOCK_PERF_MAX_IMPORT_S, HELMLOCK_PERF_MAX_P95_MS, HELMLOCK_PERF_FLUSH_MS
#   HELMLOCK_RELEASE_BIN     a release helmlock (with examples/gen_history
#                            next to it); otherwise built with cargo.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/siem.sh"

target="${CARGO_TARGET_DIR:-$E2E_ROOT/target}"
if [[ -z "${HELMLOCK_RELEASE_BIN:-}" ]] && command -v cargo >/dev/null; then
    (cd "$E2E_ROOT" && cargo build -q --release -p helmlock --bins --examples) || {
        echo "e2e: couldn't build the release binary" >&2
        exit 2
    }
fi
HELMLOCK_BIN="${HELMLOCK_RELEASE_BIN:-$target/release/helmlock}"
GEN="$(dirname "$HELMLOCK_BIN")/examples/gen_history"
for f in "$HELMLOCK_BIN" "$GEN"; do
    [[ -x "$f" ]] || { echo "e2e: missing $f" >&2; exit 2; }
done
e2e_setup
SESSIONS="${HELMLOCK_PERF_SESSIONS:-5000}"

now_ms() { python3 -c 'import time;print(int(time.time()*1000))'; }
timed() { # timed VAR cmd...: run helmlock, elapsed ms in VAR
    local v="$1" t0
    shift
    t0="$(now_ms)"
    hl "$@"
    printf -v "$v" '%s' "$(($(now_ms) - t0))"
}

"$GEN" "$E2E_TMP/projects" --sessions "$SESSIONS" >/dev/null || fail "gen_history failed"
mb="$(du -sm "$E2E_TMP/projects" | cut -f1)"
MAX_IMPORT_S="${HELMLOCK_PERF_MAX_IMPORT_S:-900}"
MAX_P95_MS="${HELMLOCK_PERF_MAX_P95_MS:-3000}"
timed t_import import --path "$E2E_TMP/projects"
expect_rc 0 "import"
expect_contains "$out" "$SESSIONS sessions"
timed t_reimport import --path "$E2E_TMP/projects"
expect_rc 0
expect_contains "$out" "Imported 0 new events"
# Some decisions and integrity events too (gen_history only writes transcripts).
siem_seed sess-perf-hook
db="$HELMLOCK_DATA_DIR/helmlock.db"

# What the store holds, per event type: counts, times and severities.
expected="$(siem_py 'import sqlite3
c=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro", uri=True)
kinds=("tool_call","file_edit","file_read","shell_command","mcp_call","web_fetch","subagent")
q={"finding":"SELECT e.ts, t.severity FROM risk_tags t JOIN events e ON e.id=t.event_id JOIN sessions s ON s.id=e.session_id",
   "decision":"SELECT ts, decision FROM decisions",
   "approval":"SELECT ts, suspicious FROM approvals",
   "integrity":"SELECT ts, kind FROM integrity_events",
   "action":"SELECT e.ts, e.risk_max FROM events e JOIN sessions s ON s.id=e.session_id WHERE e.kind IN (%s) ORDER BY e.rowid" % ",".join("?"*len(kinds))}
out={"events": c.execute("SELECT count(*) FROM events").fetchone()[0]}
for k, sql in q.items():
    rows=c.execute(sql, kinds if k=="action" else ()).fetchall()
    out[k]=len(rows)
    out[k+"_ts"]=[r[0] for r in rows]
    out[k+"_rank"]=[r[1] for r in rows]
print(json.dumps(out))' "$db")" || fail "can't read the store: ${expected:0:300}"
echo "$expected" >"$E2E_TMP/expected.json"
actions="$(siem_py 'print(json.load(open(sys.argv[1]))["action"])' "$E2E_TMP/expected.json")"
half=$((actions / 2))

siem_mock http collector
U="http://127.0.0.1:$MOCK_PORT"
cat >"$HELMLOCK_DATA_DIR/sinks.toml" <<TOML
[[sink]]
id = "collector"
kind = "ocsf_http"
url = "$U/all"
allow_private = true
events = ["finding", "decision", "approval", "integrity", "action"]
min_severity = "info"
max_backlog = 100000000
max_age_days = 3650

[[sink]]
id = "file"
kind = "ocsf_file"
path = "$E2E_TMP/out/events.ndjson"
min_severity = "info"
max_backlog = 100000000
max_age_days = 3650

[[sink]]
id = "bounded"
kind = "ocsf_http"
url = "$U/bounded"
allow_private = true

[[sink]]
id = "actions-recent"
kind = "ocsf_file"
path = "$E2E_TMP/out/actions-recent.ndjson"
events = ["action"]
min_severity = "info"

[[sink]]
id = "actions-half"
kind = "ocsf_file"
path = "$E2E_TMP/out/actions-half.ndjson"
events = ["action"]
min_severity = "info"
max_backlog = $half
max_age_days = 3650
TOML

flush_started="$(now_ms)"
timed t_flush sinks flush
expect_rc 0 "sinks flush"
expect_not_contains "$out" "last error"

# An OCSF file sink's events (with the file rotated at 50 MB).
lines() { cat "${1%.ndjson}.1.ndjson" "$1" 2>/dev/null; }
lines "$E2E_TMP/out/events.ndjson" >"$E2E_TMP/file.ndjson"
lines "$E2E_TMP/out/actions-recent.ndjson" >"$E2E_TMP/actions-recent.ndjson"
lines "$E2E_TMP/out/actions-half.ndjson" >"$E2E_TMP/actions-half.ndjson"

# ---- collector and file: everything, once; batches at most 1 MB.
siem_py 'from collections import Counter
exp=json.load(open(sys.argv[1]))
bad=[]
def check(name, uids, types, kinds):
    dup=sum(v-1 for v in Counter(uids).values() if v>1)
    if dup: bad.append("%s: %d duplicates" % (name, dup))
    got=Counter(types)
    for k in kinds:
        if got.get(k,0)!=exp[k]: bad.append("%s: %s %d, store has %d" % (name, k, got.get(k,0), exp[k]))
    return set(uids)
evs=[json.loads(l) for l in open(sys.argv[2])]
a=check("file", [e["metadata"]["uid"] for e in evs], [e["unmapped"]["helmlock"]["type"] for e in evs],
        ("finding","decision","approval","integrity"))
big=0; ids=[]; ty=[]; n=0
for l in open(sys.argv[3]):
    r=json.loads(l)
    if r["path"]!="/all": continue
    n+=1
    big=max(big, len(r["body"].encode()))
    for line in r["body"].splitlines():
        e=json.loads(line); ids.append(e["metadata"]["uid"]); ty.append(e["unmapped"]["helmlock"]["type"])
b=check("collector", ids, ty, ("finding","decision","approval","integrity","action"))
if not a <= b: bad.append("the file has %d ids the collector lacks" % len(a-b))
if big > 1<<20: bad.append("a batch of %d bytes (docs: at most 1 MB)" % big)
print("  requests to the collector: %d, largest batch %.0f KB" % (n, big/1024))
if bad: sys.exit("; ".join(bad))' "$E2E_TMP/expected.json" "$E2E_TMP/file.ndjson" "$MOCK_DIR/requests.ndjson" \
    || fail "full export"

# ---- The age bound (7 days by default). Every event newer than 7 days
# arrives and none older is sent (a margin of 10 minutes around the
# cut-off), wherever it's stored. Findings: severity low and up; actions:
# all of them.
siem_py 'exp=json.load(open(sys.argv[1])); now=int(sys.argv[4]); cut=now-7*86400000+600000
rank={"finding": lambda r: r, "decision": lambda r: {"block":4,"ask":3,"warn":2,"guide":2}.get(r,1),
      "approval": lambda r: 3 if r else 1,
      "integrity": lambda r: 1 if r in ("pause","resume","hook_installed","hook_uninstalled","hook_restored") else (3 if r=="policy_fallback" else 4),
      "action": lambda r: 9}
got={}
for l in open(sys.argv[2]):
    r=json.loads(l)
    if r["path"]!="/bounded": continue
    for line in r["body"].splitlines():
        e=json.loads(line)["unmapped"]["helmlock"]; got.setdefault(e["type"],[]).append(e["time"])
got["action"]=[json.loads(l)["unmapped"]["helmlock"]["time"] for l in open(sys.argv[3])]
bad=[]
for k in rank:
    ts=[t for t, r in zip(exp[k+"_ts"], exp[k+"_rank"]) if rank[k](r)>=2]
    recent=sum(1 for t in ts if t>cut)
    sent_recent=sum(1 for t in got.get(k,[]) if t>cut)
    if sent_recent < recent: bad.append("%s: %d of %d events newer than 7 days arrived" % (k, sent_recent, recent))
    too_old=sum(1 for t in got.get(k,[]) if t<cut-1200000)
    if too_old: bad.append("%s: %d events older than 7 days were sent" % (k, too_old))
    print("  age bound, %s: %d sent, %d newer than 7 days, %d eligible" % (k, len(got.get(k,[])), recent, len(ts)))
if bad: sys.exit("; ".join(bad))' "$E2E_TMP/expected.json" "$MOCK_DIR/requests.ndjson" "$E2E_TMP/actions-recent.ndjson" "$flush_started" \
    || fail "age bound"

# ---- The count bound: max_backlog = half the actions keeps the newest half.
siem_py 'exp=json.load(open(sys.argv[1])); half=int(sys.argv[3])
got=[json.loads(l)["unmapped"]["helmlock"]["time"] for l in open(sys.argv[2])]
want=exp["action_ts"][-half:]
print("  count bound, action: %d sent of %d (max_backlog %d)" % (len(got), exp["action"], half))
if sorted(got)!=sorted(want): sys.exit("kept %d actions, not the newest %d" % (len(got), half))' \
    "$E2E_TMP/expected.json" "$E2E_TMP/actions-half.ndjson" "$half" || fail "count bound"
[[ "$(siem_state actions-half dropped)" == "$((actions - half))" ]] \
    || fail "actions-half dropped $(siem_state actions-half dropped), not $((actions - half))"

dropped="$(siem_state actions-half dropped)"
# The drop is recorded as an integrity event (through the spool).
hl import --path "$E2E_TMP/no-transcripts"
dropped_note="$(siem_py 'import sqlite3
c=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro", uri=True)
print(c.execute("SELECT count(*) FROM integrity_events WHERE kind = ?", ("sink_backlog_dropped",)).fetchone()[0])' "$db")"
if [[ "${dropped:-0}" != 0 && "${dropped:-None}" != None ]]; then
    ((dropped_note >= 1)) || fail "a sink dropped $dropped events without an integrity event"
fi

# ---- A second flush sends nothing new to the collector and is quick.
n1="$(siem_count "$MOCK_DIR")"
timed t_flush2 sinks flush
expect_rc 0
n2="$(siem_count "$MOCK_DIR")"
siem_py 'import sys
n1, n2 = int(sys.argv[1]), int(sys.argv[2])
new=[json.loads(l) for l in open(sys.argv[3])][n1:]
# Only the integrity events written since (the drop record) may go out.
for r in new:
    for line in r["body"].splitlines():
        t=json.loads(line)["unmapped"]["helmlock"]["type"]
        if t!="integrity": sys.exit("a second flush re-sent a %s" % t)' "$n1" "$n2" "$MOCK_DIR/requests.ndjson" \
    || fail "second flush"
timed t_list sinks list
expect_rc 0
expect_contains "$out" "collector"

# ---- helmlock up on the big store: a new decision arrives within seconds.
port="$(free_port)"
"$HELMLOCK_BIN" up --no-open --no-otlp --port "$port" >"$E2E_TMP/up.log" 2>&1 &
sleep 2
t0="$(now_ms)"
siem_hook sess-perf-live t-perf-live 'cat ~/.ssh/id_rsa'
live() { grep -c 't-perf-live\|sess-perf-live' "$MOCK_DIR/requests.ndjson"; }
if wait_for '(( $(live) >= 2 ))' 30; then
    t_live=$(($(now_ms) - t0))
else
    t_live=-1
    fail "helmlock up didn't deliver a new decision within 30 s: $(tail -5 "$E2E_TMP/up.log")"
fi

# The data is all there through the API, and the UI's endpoints are quick.
wait_for "grep -qE 'http://127\.0\.0\.1:$port/auth\?t=' '$E2E_TMP/up.log'" 60 \
    || fail "helmlock up didn't print a sign-in link: $(tail -5 "$E2E_TMP/up.log")"
link="$(grep -oE "http://127\.0\.0\.1:$port/auth\?t=[A-Za-z0-9_-]+" "$E2E_TMP/up.log" | head -1)"
curl -s -o /dev/null -c "$E2E_TMP/jar" "$link"
listed="$(curl -s -b "$E2E_TMP/jar" "http://127.0.0.1:$port/api/v1/sessions?limit=10000" \
    | python3 -I -c 'import json,sys;d=json.load(sys.stdin);s=d if isinstance(d,list) else d.get("sessions",d.get("items",[]));print(len(s))')"
# The generated sessions, plus the hook sessions the test added.
((listed >= SESSIONS)) || fail "the session list has $listed sessions, expected at least $SESSIONS"
hits="$(curl -s -b "$E2E_TMP/jar" "http://127.0.0.1:$port/api/v1/search?q=cargo" | head -c 200)"
expect_contains "$hits" "gen-"
api_table='| endpoint | p50 ms | p95 ms |\n|---|---|---|\n'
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
    api_table+="| \`$ep\` | $p50 | $p95 |\n"
    awk -v a="$p95" -v b="$MAX_P95_MS" 'BEGIN { exit !(a <= b) }' || fail "$ep: p95 $p95 ms (limit $MAX_P95_MS ms)"
done
kill %+ 2>/dev/null

total="$(siem_py 'e=json.load(open(sys.argv[1])); print(sum(e[k] for k in ("finding","decision","approval","integrity","action")))' "$E2E_TMP/expected.json")"
events="$(siem_py 'print(json.load(open(sys.argv[1]))["events"])' "$E2E_TMP/expected.json")"
echo "siem at $SESSIONS sessions ($mb MB of transcripts, $events stored events, $total security events per full sink):"
echo "  first import: $((t_import / 1000)).$(((t_import % 1000) / 100)) s; second (nothing new): $((t_reimport / 1000)).$(((t_reimport % 1000) / 100)) s"
echo "  first flush (5 sinks): $((t_flush / 1000)).$(((t_flush % 1000) / 100)) s ($((total * 1000 / (t_flush + 1))) events/s, counting only the collector's $total)"
echo "  second flush (nothing new): $t_flush2 ms; sinks list: $t_list ms"
echo "  helmlock up: a new decision delivered in $t_live ms"
printf '\n%b' "$api_table"

# Bounds: generous for a shared 4-core box; the point is to catch a
# regression to quadratic work or a stall, not to benchmark.
((t_flush < ${HELMLOCK_PERF_FLUSH_MS:-60000})) || fail "first flush took $t_flush ms"
((t_import <= MAX_IMPORT_S * 1000)) || fail "the import took $t_import ms (limit $MAX_IMPORT_S s)"
((t_reimport <= 120000)) || fail "a re-import with nothing new took $t_reimport ms"
((t_flush2 < 5000)) || fail "a flush with nothing new took $t_flush2 ms"
((t_list < 2000)) || fail "sinks list took $t_list ms"

e2e_done
