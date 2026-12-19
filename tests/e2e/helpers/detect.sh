# Helpers for the detect-*.sh end-to-end tests (sourced after lib.sh).
#
# Each case drives the same synthetic action sequence down both paths:
#   live:   Claude Code hook payloads into `helmlock hook` (session sess-hook-NAME)
#   import: a Claude Code transcript imported by `helmlock import` (sess-import-NAME)
# then compares the stored findings (rule id and severity, per session) and the
# hook's own pre-tool decisions.
#
#   detect_init                     project dir, transcript dir
#   detect_policy_all block         every built-in rule at `block` (plus extra TOML)
#   detect_case NAME 'STEPS_JSON'   run both paths (no import yet)
#   detect_import                   import transcripts and the hook spool
#   detect_expect NAME RULE [SEV]   RULE fired in both paths (and the hook decided it)
#   detect_expect_none NAME RULE    RULE fired in neither path
#   detect_same NAME                both paths produced the same findings
#
# Steps: [{"prompt":"..."}, {"tool":"Bash","input":{...},"output":"...","error":false}]

DETECT_GEN="$E2E_ROOT/tests/e2e/helpers/detect_gen.py"
DETECT_RULES="$E2E_ROOT/crates/core/rules/default.toml"

detect_init() {
    DETECT_PROJECT="$E2E_TMP/proj"
    DETECT_TDIR="$HOME/.claude/projects/-detect-proj"
    mkdir -p "$DETECT_PROJECT" "$DETECT_TDIR" "$HELMLOCK_DATA_DIR"
    DETECT_REPLIES="$E2E_TMP/replies"
    DETECT_EXPORTS="$E2E_TMP/exports"
    mkdir -p "$DETECT_REPLIES" "$DETECT_EXPORTS"
}

# Every built-in rule id.
detect_rule_ids() {
    python3 -I -c 'import sys,tomllib;[print(r["id"]) for r in tomllib.load(open(sys.argv[1],"rb"))["rule"]]' "$DETECT_RULES"
}

# A rule's severity: from rules.toml in the data directory (custom rules and
# overrides) or else the built-in rules.
detect_rule_severity() {
    python3 -I -c '
import os, sys, tomllib
rules = []
for f in sys.argv[2:]:
    if os.path.exists(f):
        rules += tomllib.load(open(f, "rb")).get("rule", [])
print(next(r["severity"] for r in rules if r["id"] == sys.argv[1]))' "$1" "$HELMLOCK_DATA_DIR/rules.toml" "$DETECT_RULES"
}

# Rules checked only after the tool ran (on its output or the inventory):
# they can't ask or block, and helmlock refuses a policy that says so.
detect_post_rule_ids() {
    python3 -I -c '
import sys, tomllib
for r in tomllib.load(open(sys.argv[1], "rb"))["rule"]:
    if r.get("kinds") == ["tool_result"] or "inventory_change" in r or "output" in r:
        print(r["id"])' "$DETECT_RULES"
}

# rules.toml with every built-in rule at DECISION (post-tool rules at
# `warn`); $2 is appended verbatim.
detect_policy_all() {
    local post
    post=" $(detect_post_rule_ids | tr '\n' ' ') "
    {
        echo "[decisions]"
        detect_rule_ids | while read -r id; do
            if [[ "$post" == *" $id "* ]]; then
                printf '"%s" = "warn"\n' "$id"
            else
                printf '"%s" = "%s"\n' "$id" "$1"
            fi
        done
        [[ -n "${2:-}" ]] && printf '%s\n' "$2"
    } >"$HELMLOCK_DATA_DIR/rules.toml"
}

detect_case() {
    python3 -I "$DETECT_GEN" case "$1" "$2" "${3:-$DETECT_PROJECT}" "$HELMLOCK_BIN" "$DETECT_TDIR" \
        >"$DETECT_REPLIES/$1.jsonl" || fail "case $1: generator failed"
}

detect_import() {
    hl import
    expect_rc 0 "import"
    rm -f "$DETECT_EXPORTS"/*
}

# "rule severity" lines for one session.
detect_findings() {
    local f="$DETECT_EXPORTS/$1.json"
    if [[ ! -s "$f" ]]; then
        "$HELMLOCK_BIN" export "$1" --format json >"$f" 2>/dev/null || : >"$f"
    fi
    [[ -s "$f" ]] && python3 -I "$DETECT_GEN" findings "$f"
}

# Rule ids the hook decided on (ask/block) in a live session.
detect_decided() {
    python3 -I "$DETECT_GEN" decided "$HELMLOCK_DATA_DIR/spool/sess-hook-$1.jsonl"
}

# The PreToolUse replies of a live case.
detect_replies() { cat "$DETECT_REPLIES/$1.jsonl"; }

_detect_has() { grep -qxF -- "$2" <<<"$1"; }

detect_expect() {
    local name="$1" rule="$2" sev="${3:-}"
    [[ -n "$sev" ]] || sev="$(detect_rule_severity "$rule")"
    local h i d
    h="$(detect_findings "sess-hook-$name")"
    i="$(detect_findings "sess-import-$name")"
    d="$(detect_decided "$name")"
    _detect_has "$h" "$rule $sev" || fail "$name: live (hook) path lacks '$rule $sev'; has: $(tr '\n' ',' <<<"$h")"
    _detect_has "$i" "$rule $sev" || fail "$name: import path lacks '$rule $sev'; has: $(tr '\n' ',' <<<"$i")"
    if [[ "${DETECT_NO_DECISION:-}" != *" $rule "* ]]; then
        _detect_has "$d" "$rule" || fail "$name: hook didn't decide '$rule'; decided: $(tr '\n' ',' <<<"$d")"
    fi
}

detect_expect_none() {
    local name="$1" rule="$2"
    local h i d
    h="$(detect_findings "sess-hook-$name")"
    i="$(detect_findings "sess-import-$name")"
    d="$(detect_decided "$name")"
    grep -q "^$rule " <<<"$h" && fail "$name: live path wrongly has $rule"
    grep -q "^$rule " <<<"$i" && fail "$name: import path wrongly has $rule"
    _detect_has "$d" "$rule" && fail "$name: hook wrongly decided $rule"
    return 0
}

# Same findings in both paths (rule id and severity). First-seen rules are
# left out: their scope is "ever on this machine", so whichever path imports
# a shared domain or MCP server first gets the finding (cases that test them
# use a name of their own per path).
detect_same() {
    local h i skip='^(network\.new-domain|supply-chain\.new-mcp-server) '
    h="$(detect_findings "sess-hook-$1" | grep -Ev "$skip")"
    i="$(detect_findings "sess-import-$1" | grep -Ev "$skip")"
    [[ "$h" == "$i" ]] || fail "$1: findings differ. live: $(tr '\n' ',' <<<"$h") import: $(tr '\n' ',' <<<"$i")"
}

# JSON-quote a string (for building steps).
detect_json() { python3 -I -c 'import json,sys;print(json.dumps(sys.argv[1]))' "$1"; }

# Steps for "prompt, then one Bash command".
detect_bash_steps() {
    printf '[{"prompt":"do the task"},{"tool":"Bash","input":{"command":%s},"output":%s}]' \
        "$(detect_json "$1")" "$(detect_json "${2:-ok}")"
}
