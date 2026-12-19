#!/usr/bin/env bash
# docs/bypass-catalog.md tier-B row "Tool calls that ran while the hook was
# gone, off, or skipped (Claude Code)": after `install`, a transcript tool
# call the hook never saw becomes an integrity.enforcement_gap finding, and
# a session the hook never saw one integrity.unhooked_session finding; failed
# calls, calls before the install and calls inside the 60 s grace period
# don't count. Gaps are judged against the real clock, so this test waits
# out the grace period once (about a minute).
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/protect.sh"
pt_setup
installed_at="$(date +%s)"
proj="$HOME/.claude/projects/-tmp-demo"
mkdir -p "$proj"

# Transcript lines (Claude Code's format). ts SECONDS-FROM-EPOCH
iso() { date -u -d "@$1" +%Y-%m-%dT%H:%M:%S.000Z; }
call() { # session uuid epoch id
    printf '{"type":"assistant","uuid":"%s","sessionId":"%s","timestamp":"%s","cwd":"/tmp/demo","message":{"id":"%s","role":"assistant","model":"m","content":[{"type":"tool_use","id":"%s","name":"Bash","input":{"command":"ls"}}]}}\n' "$2" "$1" "$(iso "$3")" "$2" "$4"
}
result() { # session uuid epoch id is_error
    printf '{"type":"user","uuid":"%s","sessionId":"%s","timestamp":"%s","cwd":"/tmp/demo","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"%s","is_error":%s,"content":"ok"}]}}\n' "$2" "$1" "$(iso "$3")" "$4" "$5"
}
hooked() { # session id: the PreToolUse reached the installed hook
    pt_send "$(pt_payload PreToolUse Bash '{"command": "ls"}' "$1" /tmp/demo "$2")"
}

t="$installed_at"
{
    call sess-gap-a a0 $((t - 3600)) toolu_before # before the install
    call sess-gap-a a1 $((t + 1)) toolu_seen_1
    result sess-gap-a r1 $((t + 1)) toolu_seen_1 false
    call sess-gap-a a2 $((t + 2)) toolu_seen_2
    result sess-gap-a r2 $((t + 2)) toolu_seen_2 false
    call sess-gap-a a3 $((t + 3)) toolu_unseen # ran without the hook
    result sess-gap-a r3 $((t + 3)) toolu_unseen false
    call sess-gap-a a4 $((t + 4)) toolu_failed # failed: never ran
    result sess-gap-a r4 $((t + 4)) toolu_failed true
} >"$proj/sess-gap-a.jsonl"
{
    call sess-gap-b b1 $((t + 5)) toolu_b1 # a session the hook never saw
    call sess-gap-b b2 $((t + 6)) toolu_b2
} >"$proj/sess-gap-b.jsonl"
hooked sess-gap-a toolu_seen_1
hooked sess-gap-a toolu_seen_2

findings() {
    pt_sql "SELECT e.tool_use_id || ':' || t.rule_id FROM risk_tags t JOIN events e ON e.id = t.event_id
            WHERE t.rule_id LIKE 'integrity.%' ORDER BY e.tool_use_id"
}

# Inside the grace period: nothing is judged yet.
hl import
expect_rc 0 "first import"
[[ -z "$(findings)" ]] || fail "no gap inside the grace period, got: $(findings)"

# Past the grace period.
while (($(date +%s) < installed_at + 66)); do sleep 1; done
young="$(date +%s)"
call sess-gap-a a5 "$young" toolu_young >>"$proj/sess-gap-a.jsonl"
hl import
expect_rc 0 "second import"
f="$(findings)"
expect_contains "$f" "toolu_unseen:integrity.enforcement_gap"
expect_contains "$f" "toolu_b1:integrity.unhooked_session"
for not in toolu_seen_1 toolu_seen_2 toolu_failed toolu_before toolu_b2 toolu_young; do
    expect_not_contains "$f" "$not:"
done
[[ "$(printf '%s\n' "$f" | grep -c .)" == 2 ]] || fail "exactly two findings expected, got: $f"

# Each call is judged once: another import adds nothing.
hl import
[[ "$(findings)" == "$f" ]] || fail "a second pass shouldn't change the findings: $(findings)"

# Severity as documented: a gap is high, an unhooked session medium.
sev="$(pt_sql "SELECT rule_id || ':' || severity FROM risk_tags WHERE rule_id LIKE 'integrity.%' ORDER BY rule_id")"
expect_contains "$sev" "integrity.enforcement_gap:4" # Severity::High
expect_contains "$sev" "integrity.unhooked_session:3" # Severity::Medium
# Findable from the terminal too.
hl search 'risk:high'
expect_contains "$out" "sess-gap-a"

e2e_done
