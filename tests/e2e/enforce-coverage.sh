#!/usr/bin/env bash
# coverage: what helmlock sees and can do per agent. The printed table
# matches docs/enforcement-coverage.md, and its claims match what install
# actually writes into each agent's config (events, timeouts, fail switches).
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
e2e_setup
source "$E2E_ROOT/tests/e2e/helpers/enforce.sh"

hl coverage
expect_rc 0
for label in "Claude Code" "Codex CLI" "Cursor" "Gemini CLI" "Copilot CLI"; do
    expect_contains "$out" "$label"
done
expect_contains "$out" "pre-tool hook sees:"

hl coverage --markdown
expect_rc 0
printf '%s\n' "$out" >"$E2E_TMP/coverage.md"
sed -n '/<!-- coverage:begin -->/,/<!-- coverage:end -->/p' "$E2E_ROOT/docs/enforcement-coverage.md" | sed '1d;$d' >"$E2E_TMP/doc.md"
diff -u "$E2E_TMP/doc.md" "$E2E_TMP/coverage.md" >"$E2E_TMP/cov.diff" || fail "coverage --markdown differs from docs/enforcement-coverage.md: $(head -20 "$E2E_TMP/cov.diff")"

hl coverage --json
expect_rc 0
printf '%s' "$out" >"$E2E_TMP/coverage.json"

# The claims, against a real install: observe-only first, then a policy
# that asks (fail closed, longer timeout).
install_all
check_claims() {
    python3 - "$E2E_TMP/coverage.json" "$HOME" "$1" <<'PY'
import json, sys
cov_path, home, asks = sys.argv[1], sys.argv[2], sys.argv[3] == "asks"
files = {
    "claude-code": ".claude/settings.json",
    "codex": ".codex/hooks.json",
    "cursor": ".cursor/hooks.json",
    "gemini-cli": ".gemini/settings.json",
    "copilot-cli": ".copilot/hooks/helmlock.json",
}
pre = {"claude-code": ["PreToolUse"], "codex": ["PreToolUse"],
       "cursor": ["preToolUse", "beforeShellExecution", "beforeMCPExecution", "beforeReadFile"],
       "gemini-cli": ["BeforeTool"], "copilot-cli": ["PreToolUse"]}
cov = json.load(open(cov_path))
assert sorted(c["agent"] for c in cov) == sorted(files), [c["agent"] for c in cov]
errors = []
def handler(hooks, event):
    for e in hooks.get(event, []):
        for h in e.get("hooks", [e]):
            if "helmlock" in (h.get("command") or h.get("bash") or ""):
                return h
for c in cov:
    a = c["agent"]
    hooks = json.load(open(f"{home}/{files[a]}"))["hooks"]
    ours = sorted(ev for ev in hooks if handler(hooks, ev))
    if sorted(c["events"]) != ours:
        errors.append(f"{a}: coverage says {sorted(c['events'])}, install wrote {ours}")
    # Timeout: "N s, or the approval wait + 30 s when a rule asks".
    short = int(c["timeout"].split(" ")[0])
    for ev in pre[a]:
        h = handler(hooks, ev)
        t = h.get("timeout", h.get("timeoutSec"))
        if a == "gemini-cli":
            t //= 1000
        want = 90 if asks else short
        if t != want:
            errors.append(f"{a} {ev}: timeout {t}, expected {want} ({c['timeout']})")
        switch = {"claude-code": ("onFailure", "block"), "codex": ("onFailure", "block"),
                  "cursor": ("failClosed", True)}.get(a)
        on_failure = c["on_failure"]
        if switch:
            k, v = switch
            assert k in on_failure, (a, on_failure)
            if (h.get(k) == v) != asks:
                errors.append(f"{a} {ev}: {k}={h.get(k)!r} but coverage says: {on_failure}")
        elif any(k in h for k in ("onFailure", "failClosed")):
            errors.append(f"{a} {ev}: has a fail switch, coverage says: {on_failure}")
print("\n".join(errors))
sys.exit(1 if errors else 0)
PY
}
res="$(check_claims observes)" || fail "coverage vs install (observe-only): $res"
hl policy set rce.pipe-to-shell ask
expect_rc 0
res="$(check_claims asks)" || fail "coverage vs install (a rule asks): $res"

e2e_done
