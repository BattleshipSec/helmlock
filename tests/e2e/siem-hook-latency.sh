#!/usr/bin/env bash
# Hook latency with SIEM sinks configured, measured the way an agent sees
# it: spawning the real `helmlock hook` process (release build) with a
# Claude Code PreToolUse payload. docs/siem.md promises export "never
# slows an agent down: the hook doesn't know sinks exist"; docs/enforcement.md
# sets the target (p99 under 30 ms) and the CI gate (60 ms on shared
# runners), used here as the gate (HELMLOCK_HOOK_P99_MS).
#
# Part 1, per scenario: default policy, one rule at block, the strict
# preset, then the strict preset with sinks pointing at a receiver that
# never answers and a port nobody listens on (p95 within the gate; dead
# sinks within 50% + 40 ms of the same scenario; the hook never contacts
# a sink).
# Part 2, round-robin across three data dirs so machine load hits each
# alike: no sinks.toml; six sinks that fail every way (refused, hanging,
# unroutable syslog, missing credentials) with `helmlock up` running, its
# dispatcher retrying them, and a backlog of 1,000 decisions; and a
# sinks.toml that doesn't parse. p99 within the gate, the same answer,
# and no slower than the baseline beyond noise.
#
# HELMLOCK_HOOK_RUNS sets runs per scenario (200). Synthetic data only.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/siem.sh"

target="${CARGO_TARGET_DIR:-$E2E_ROOT/target}"
if [[ -z "${HELMLOCK_RELEASE_BIN:-}" ]] && command -v cargo >/dev/null; then
    (cd "$E2E_ROOT" && cargo build -q --release -p helmlock --bins) || {
        echo "e2e: couldn't build the release binary" >&2
        exit 2
    }
fi
HELMLOCK_BIN="${HELMLOCK_RELEASE_BIN:-$target/release/helmlock}"
[[ -x "$HELMLOCK_BIN" ]] || { echo "e2e: no release binary at $HELMLOCK_BIN" >&2; exit 2; }
e2e_setup
RUNS="${HELMLOCK_HOOK_RUNS:-200}"
GATE="${HELMLOCK_HOOK_P99_MS:-60}"

# ---- Part 1: scenarios one after another.
# bench SCENARIO TOOL_INPUT_JSON EXPECT(deny|allow): prints "name p50 p95 max".
bench() {
    siem_py 'import subprocess, time
bin, name, tool_input, expect, runs = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])
times=[]
for i in range(runs):
    body=json.dumps({"session_id":"sess-latency","hook_event_name":"PreToolUse","cwd":"/tmp/demo",
        "tool_name":"Bash","tool_use_id":"t-lat-%d" % i,"tool_input":json.loads(tool_input),"permission_mode":"default"})
    t=time.perf_counter()
    p=subprocess.run([bin,"hook"],input=body.encode(),capture_output=True,timeout=30)
    times.append((time.perf_counter()-t)*1000)
    denied=b"\"deny\"" in p.stdout
    if p.returncode!=0 or denied!=(expect=="deny"):
        sys.exit("%s: run %d: exit %d, expected %s, got %r" % (name, i, p.returncode, expect, p.stdout[:200]))
times.sort()
pct=lambda q: times[min(len(times)-1, round((len(times)-1)*q))]
print("%s %.1f %.1f %.1f" % (name.replace(" ","_"), pct(0.5), pct(0.95), times[-1]))' \
        "$HELMLOCK_BIN" "$1" "$2" "$3" "$RUNS"
}

results=()
run() {
    local r
    r="$(bench "$@")" || { fail "$r"; return; }
    results+=("$r")
}

SSH='{"command":"cat ~/.ssh/id_rsa"}'
SAFE='{"command":"cargo test"}'

run "default policy, shell" "$SSH" allow
hl policy set secret-read.ssh block
run "one rule at block, matching" "$SSH" deny
run "one rule at block, harmless" "$SAFE" allow
hl policy preset strict
expect_rc 0
run "strict preset, matching" "$SSH" deny
run "strict preset, harmless" "$SAFE" allow

# A sink whose receiver accepts connections and never answers, plus one
# nobody listens on, and a backlog waiting for them.
siem_mock http dead
siem_rules "$MOCK_PORT" '[{"action":"sleep","seconds":60}]'
cat >"$HELMLOCK_DATA_DIR/sinks.toml" <<TOML
[[sink]]
id = "hung"
kind = "ocsf_http"
url = "http://127.0.0.1:$MOCK_PORT/ingest"
allow_private = true
events = ["finding", "decision", "approval", "integrity", "action"]

[[sink]]
id = "refused"
kind = "webhook"
url = "http://127.0.0.1:$(free_port)/hook"
allow_private = true
TOML
hl import --path "$E2E_TMP/none"
run "strict preset, matching, dead sinks" "$SSH" deny
run "strict preset, harmless, dead sinks" "$SAFE" allow
[[ "$(siem_count "$MOCK_DIR")" == 0 ]] || fail "the hook contacted a sink"

printf '\n| scenario | p50 ms | p95 ms | max ms |\n|---|---|---|---|\n'
for r in "${results[@]}"; do
    read -r name p50 p95 max <<<"$r"
    printf '| %s | %s | %s | %s |\n' "${name//_/ }" "$p50" "$p95" "$max"
    awk -v a="$p95" -v b="$GATE" 'BEGIN { exit !(a <= b) }' \
        || fail "${name//_/ }: p95 $p95 ms is over $GATE ms"
done
echo "($RUNS runs per scenario; synthetic payloads)"

# Dead sinks add no latency: within 50% (and 40 ms) of the same scenario.
base="$(printf '%s\n' "${results[@]}" | awk '$1=="strict_preset,_matching" {print $2}')"
dead="$(printf '%s\n' "${results[@]}" | awk '$1=="strict_preset,_matching,_dead_sinks" {print $2}')"
if [[ -n "$base" && -n "$dead" ]]; then
    awk -v a="$dead" -v b="$base" 'BEGIN { exit !(a <= b * 1.5 + 40) }' \
        || fail "dead sinks slowed the hook: p50 $base ms -> $dead ms"
else
    fail "missing results for the dead-sink comparison"
fi


# ---- Part 2: round-robin, with a busy dispatcher.
mk() { # a data dir with one rule at block
    mkdir -p "$E2E_TMP/$1"
    HELMLOCK_DATA_DIR="$E2E_TMP/$1" "$HELMLOCK_BIN" policy set secret-read.ssh block >/dev/null 2>&1
}
mk baseline
mk sinks
mk broken

# ---- sinks: every way a destination can fail, and a busy dispatcher.
siem_mock http hang
siem_rules "$MOCK_PORT" '[{"action": "sleep", "seconds": 30}]'
HANG="$MOCK_PORT"
DEAD="$(free_port)" # nothing listens
cat >"$E2E_TMP/sinks/sinks.toml" <<TOML
[[sink]]
id = "refused"
kind = "ocsf_http"
url = "http://127.0.0.1:$DEAD/ingest"
allow_private = true
min_severity = "info"

[[sink]]
id = "hanging"
kind = "splunk_hec"
url = "http://127.0.0.1:$HANG/services/collector/event"
token_env = "SIEM_TOKEN"
allow_private = true

[[sink]]
id = "unroutable"
kind = "syslog"
url = "tcp://10.255.255.1:514"
allow_private = true

[[sink]]
id = "no-credentials"
kind = "elastic"
url = "http://127.0.0.1:$DEAD"
token_env = "SIEM_MISSING_TOKEN"
allow_private = true

[[sink]]
id = "webhook"
kind = "webhook"
url = "http://127.0.0.1:$HANG/webhook"
allow_private = true
events = ["decision", "finding", "integrity", "approval", "action"]

[[sink]]
id = "file"
kind = "ocsf_file"
path = "$E2E_TMP/out/events.ndjson"
min_severity = "info"
TOML
export SIEM_TOKEN="tok""-synthetic"
# A backlog: 1,000 blocked decisions waiting for the dead sinks.
for i in $(seq 1 1000); do
    printf '{"session_id":"sess-backlog","hook_event_name":"PreToolUse","cwd":"/tmp/demo","tool_name":"Bash","tool_use_id":"t-backlog-%s","tool_input":{"command":"cat ~/.ssh/id_rsa"},"permission_mode":"default"}' "$i" \
        | HELMLOCK_DATA_DIR="$E2E_TMP/sinks" "$HELMLOCK_BIN" hook >/dev/null 2>&1
done
HELMLOCK_DATA_DIR="$E2E_TMP/sinks" "$HELMLOCK_BIN" import --path "$E2E_TMP/no-transcripts" >/dev/null 2>&1
port="$(free_port)"
HELMLOCK_DATA_DIR="$E2E_TMP/sinks" "$HELMLOCK_BIN" up --no-open --no-otlp --port "$port" >"$E2E_TMP/up.log" 2>&1 &
# Wait until the dispatcher is at work: the file sink has the backlog.
wait_for "[[ \$(wc -l <'$E2E_TMP/out/events.ndjson' 2>/dev/null || echo 0) -ge 1000 ]]" 60 \
    || fail "the dispatcher didn't start: $(tail -5 "$E2E_TMP/up.log")"

printf '[[sink]]\nid = "broken"\nkind = \n' >"$E2E_TMP/broken/sinks.toml"

# ---- Measure, round-robin so load on the machine hits every scenario alike.
result="$(siem_py '
import subprocess, time
bin, tmp, runs = sys.argv[1], sys.argv[2], int(sys.argv[3])
names = ["baseline", "sinks", "broken"]
times = {n: [] for n in names}
answers = {n: set() for n in names}
env = dict(os.environ)
def call(n, i):
    env["HELMLOCK_DATA_DIR"] = os.path.join(tmp, n)
    body = json.dumps({"session_id": "sess-lat-" + n, "hook_event_name": "PreToolUse", "cwd": "/tmp/demo",
        "tool_name": "Bash", "tool_use_id": "t-lat-%d" % i, "tool_input": {"command": "cat ~/.ssh/id_rsa"},
        "permission_mode": "default"}).encode()
    t = time.perf_counter()
    p = subprocess.run([bin, "hook"], input=body, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
    ms = (time.perf_counter() - t) * 1000
    try:
        a = json.loads(p.stdout)["hookSpecificOutput"]["permissionDecision"]
    except Exception:
        a = "rc=%d %r" % (p.returncode, p.stdout[:80])
    return ms, a
for i in range(10):  # warm-up
    for n in names: call(n, -1 - i)
for i in range(runs):
    for n in names:
        ms, a = call(n, i)
        times[n].append(ms); answers[n].add(a)
def pct(v, p):
    v = sorted(v); return v[min(len(v) - 1, round((len(v) - 1) * p))]
out = {}
for n in names:
    out[n] = {"p50": pct(times[n], .5), "p95": pct(times[n], .95), "p99": pct(times[n], .99),
              "max": max(times[n]), "answers": sorted(answers[n])}
print(json.dumps(out))
' "$HELMLOCK_BIN" "$E2E_TMP" "$RUNS")" || fail "measuring failed: $result"

echo "hook latency, release build, $RUNS runs per scenario (ms):"
siem_py 'r=json.loads(sys.argv[1])
print("  | scenario | p50 | p95 | p99 | max |")
for n, v in r.items():
    print("  | %s | %.1f | %.1f | %.1f | %.1f |" % (n, v["p50"], v["p95"], v["p99"], v["max"]))' "$result"

siem_py 'r=json.loads(sys.argv[1]); gate=float(sys.argv[2]); bad=[]
for n, v in r.items():
    if v["answers"] != ["deny"]: bad.append("%s answered %s, not deny" % (n, v["answers"]))
    if v["p99"] > gate: bad.append("%s p99 %.1f ms > %.0f ms" % (n, v["p99"], gate))
# No slower than the baseline beyond noise (interleaved runs, same load).
b = r["baseline"]["p50"]
for n in ("sinks", "broken"):
    if r[n]["p50"] > max(b * 1.5, b + 5): bad.append("%s p50 %.1f ms vs baseline %.1f ms" % (n, r[n]["p50"], b))
if bad: sys.exit("; ".join(bad))' "$result" "$GATE" || fail "hook latency"

# The hook never touched the sinks: no state was written in the dirs
# without a dispatcher, and the hanging collector only ever saw the
# dispatcher (one connection at a time, never thousands of hook calls).
[[ ! -e "$E2E_TMP/broken/sinks" ]] || fail "the hook wrote sink state"
n="$(siem_count "$MOCK_DIR")"
((n < 20)) || fail "the hanging collector got $n requests during the hook runs"

# The dispatcher is still alive and the hooks' decisions were recorded.
kill -0 %+ 2>/dev/null || fail "helmlock up died: $(tail -5 "$E2E_TMP/up.log")"
HELMLOCK_DATA_DIR="$E2E_TMP/sinks" "$HELMLOCK_BIN" sinks list >"$E2E_TMP/list.txt" 2>&1
list="$(cat "$E2E_TMP/list.txt")"
expect_contains "$list" "no-credentials"
expect_contains "$list" "refused"

e2e_done
