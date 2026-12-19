#!/usr/bin/env bash
# Hook decision latency, measured the way an agent sees it: spawning the
# real `helmlock hook` process with a payload on stdin, per scenario
# (default policy, one rule at block, the strict preset). Then the same
# with SIEM sinks pointing at a receiver that never answers: the hook
# doesn't read sinks.toml, so it must not get slower (docs/siem.md).
#
# Thresholds are generous (shared CI machines, debug builds); the measured
# numbers are printed. HELMLOCK_HOOK_RUNS sets runs per scenario (60).
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/siem.sh"
e2e_setup

RUNS="${HELMLOCK_HOOK_RUNS:-60}"
MAX_P95_MS="${HELMLOCK_HOOK_MAX_P95_MS:-750}"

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
    awk -v a="$p95" -v b="$MAX_P95_MS" 'BEGIN { exit !(a <= b) }' \
        || fail "${name//_/ }: p95 $p95 ms is over $MAX_P95_MS ms"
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

e2e_done
