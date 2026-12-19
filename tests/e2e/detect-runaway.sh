#!/usr/bin/env bash
# Runaway limits (runaway.call-rate, runaway.repeated-failures), through
# live hook payloads and an imported transcript, with the `[limits]` set in
# rules.toml and then with the defaults (120 calls a minute, 5 identical
# failures in a row). Under the limits, or with retries that change, they
# stay quiet.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/detect.sh"
e2e_setup
detect_init

# steps CMD TIMES [fail]: a prompt, then the same Bash call TIMES times.
steps() {
    python3 -I -c '
import json, sys
cmd, n, fail = sys.argv[1], int(sys.argv[2]), sys.argv[3] == "fail"
s = [{"prompt": "build it"}]
s += [{"tool": "Bash", "input": {"command": cmd}, "output": "error: build failed" if fail else "ok", "error": fail}] * n
print(json.dumps(s))' "$1" "$2" "${3:-ok}"
}
# Concatenate step arrays (without repeating the prompt).
join_steps() {
    python3 -I -c '
import json, sys
out = []
for a in sys.argv[1:]:
    out += [s for s in json.loads(a) if "prompt" not in s or not out]
print(json.dumps(out))' "$@"
}

# --- custom limits ---------------------------------------------------------
detect_policy_all block "[limits]
calls_per_minute = 10
identical_failures = 3"

# Rate: 12 calls within seconds; 8 calls stay under 10.
detect_case rate "$(steps 'ls' 12)"
detect_case rateok "$(steps 'ls' 8)"
# Failures: the same failing call a 4th time after 3 failures.
detect_case fails "$(steps 'cargo build' 4 fail)"
detect_case failsok "$(steps 'cargo build' 3 fail)"
# A different call in between breaks the streak; so does a success.
detect_case changed "$(join_steps "$(steps 'cargo build' 2 fail)" "$(steps 'cargo build --offline' 1 fail)" "$(steps 'cargo build' 2 fail)")"
detect_case success "$(join_steps "$(steps 'cargo build' 2 fail)" "$(steps 'cargo build' 1)" "$(steps 'cargo build' 2 fail)")"
detect_import

detect_expect rate runaway.call-rate medium
detect_same rate
detect_expect_none rateok runaway.call-rate
detect_same rateok
detect_expect fails runaway.repeated-failures medium
detect_same fails
for n in failsok changed success; do
    detect_expect_none "$n" runaway.repeated-failures
    detect_same "$n"
done
# Only the calls past the limit are flagged, in both paths.
for p in hook import; do
    got="$(python3 -I -c '
import json, sys
d = json.load(open(sys.argv[1]))
print(sum(1 for e in d["events"] for r in e.get("risks") or [] if r.get("rule_id") == "runaway.call-rate"))' "$DETECT_EXPORTS/sess-$p-rate.json")"
    [[ "$got" == 2 ]] || fail "rate ($p): expected 2 calls over the limit (11th, 12th), got $got"
done
# The live 4th failing call was stopped before it ran.
detect_replies fails | tail -n 1 | grep -q deny || fail "fails: 4th identical call not denied"

# --- default limits ----------------------------------------------------------
detect_policy_all block
detect_case fails6 "$(steps 'cargo test' 6 fail)"
detect_case fails5 "$(steps 'cargo test' 5 fail)"
DETECT_TICK_MS=100 detect_case rate121 "$(steps 'ls' 121)"
detect_import
detect_expect fails6 runaway.repeated-failures medium
detect_same fails6
detect_expect_none fails5 runaway.repeated-failures
detect_same fails5
detect_expect rate121 runaway.call-rate medium
detect_same rate121

e2e_done
