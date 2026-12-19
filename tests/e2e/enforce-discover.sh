#!/usr/bin/env bash
# discover: the agents on this machine (by config directory, binary on PATH
# or running process), their MCP servers (and whether each was seen in use),
# and whether helmlock's hooks are in place. Read-only.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
e2e_setup
source "$E2E_ROOT/tests/e2e/helpers/enforce.sh"

# Only this test's fake binaries on PATH (plus the system's basics).
mkdir -p "$E2E_TMP/bin"
export PATH="$E2E_TMP/bin:/usr/bin:/bin"

# JSON entry for an agent id: discover_get ID FIELD.
discover_json() { "$HELMLOCK_BIN" discover --json >"$E2E_TMP/discover.json" 2>&1; }
dget() {
    python3 - "$E2E_TMP/discover.json" "$1" "$2" <<'PY'
import json, sys
path, agent, field = sys.argv[1:]
for f in json.load(open(path)):
    if f["id"] == agent:
        v = f[field]
        print(json.dumps(v) if not isinstance(v, str) else v)
        sys.exit(0)
print("absent")
PY
}

discover_json || fail "discover --json failed"
for a in codex cursor gemini-cli copilot-cli aider goose; do
    [[ "$(dget "$a" id)" == absent ]] || fail "$a found on an empty machine"
done

# Agents by config directory, with MCP servers configured.
mkdir -p "$HOME/.claude" "$HOME/.codex" "$HOME/.cursor" "$HOME/.gemini" "$HOME/.copilot"
cat >"$HOME/.codex/config.toml" <<'TOML'
[mcp_servers.tracker]
command = "tracker-mcp"
TOML
echo '{"mcpServers": {"docs": {"command": "docs-mcp"}, "tracker": {"command": "tracker-mcp"}}}' >"$HOME/.cursor/mcp.json"
echo '{"mcpServers": {"notes": {"command": "notes-mcp"}}}' >"$HOME/.gemini/settings.json"
echo '{"mcpServers": {"tracker": {"command": "tracker-mcp"}}}' >"$HOME/.claude.json"
mkdir -p "$E2E_TMP/proj"
echo '{"mcpServers": {"projsrv": {"command": "proj-mcp"}}}' >"$E2E_TMP/proj/.mcp.json"
# An agent helmlock can't hook, found by its binary on PATH; another found
# because it's running.
printf '#!/bin/sh\nexit 0\n' >"$E2E_TMP/bin/aider"
chmod +x "$E2E_TMP/bin/aider"
cp "$(command -v sleep)" "$E2E_TMP/bin/goose"
"$E2E_TMP/bin/goose" 30 &
GOOSE=$!
wait_for "grep -qx goose /proc/$GOOSE/comm" 5 || echo "note: process names unavailable here"

cd "$E2E_TMP/proj" || exit 2
discover_json || fail "discover --json failed"
for a in claude-code codex cursor gemini-cli copilot-cli; do
    [[ "$(dget "$a" installed)" == true ]] || fail "$a not found by its config directory"
    [[ "$(dget "$a" hooks)" == "not installed" ]] || fail "$a hooks: $(dget "$a" hooks)"
    expect_contains "$(dget "$a" flags)" "helmlock install --agent $a"
done
expect_contains "$(dget codex mcp_servers)" '"tracker"'
expect_contains "$(dget cursor mcp_servers)" '"docs"'
expect_contains "$(dget gemini-cli mcp_servers)" '"notes"'
expect_contains "$(dget claude-code mcp_servers)" '"projsrv"'
expect_contains "$(dget claude-code mcp_servers)" '"tracker"'
expect_contains "$(dget cursor flags)" "MCP server docs is configured in Cursor but never seen in use"
[[ "$(dget aider hooks)" == "not supported" ]] || fail "aider: $(dget aider hooks)"
expect_contains "$(dget aider flags)" "isn't recorded or enforced"
if grep -qx goose "/proc/$GOOSE/comm" 2>/dev/null; then
    [[ "$(dget goose running)" == true ]] || fail "a running goose process wasn't found"
fi
kill "$GOOSE" 2>/dev/null

# Install the hooks: intact. Break one: reported.
install_all
discover_json
for a in "${ENFORCE_AGENTS[@]}"; do
    [[ "$(dget "$a" hooks)" == intact ]] || fail "$a hooks after install: $(dget "$a" hooks)"
done
python3 - "$(agent_config codex)" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
del d["hooks"]["PreToolUse"]
json.dump(d, open(p, "w"))
PY
discover_json
expect_contains "$(dget codex hooks)" "broken"
expect_contains "$(dget codex hooks)" "PreToolUse"

# An MCP server used in a recorded session counts as seen.
for ev in PreToolUse PostToolUse; do
    run_hook claude-code "$ev" "{\"session_id\":\"sess-discover-1\",\"transcript_path\":\"t\",\"cwd\":\"$E2E_TMP/proj\",\"permission_mode\":\"default\",\"hook_event_name\":\"$ev\",\"tool_name\":\"mcp__tracker__list_issues\",\"tool_input\":{},\"tool_use_id\":\"mcp-1\",\"tool_response\":{\"content\":\"[]\"}}"
done
hl import
expect_rc 0
discover_json
python3 - "$E2E_TMP/discover.json" <<'PY' || fail "tracker not marked as seen: $(cat "$E2E_TMP/discover.json")"
import json, sys
found = {f["id"]: f for f in json.load(open(sys.argv[1]))}
servers = {m["name"]: m["seen"] for m in found["claude-code"]["mcp_servers"]}
assert servers["tracker"] is True and servers["projsrv"] is False, servers
PY

# Text output, and discover changes nothing.
for a in "${ENFORCE_AGENTS[@]}"; do cp "$(agent_config "$a")" "$E2E_TMP/before-$a"; done
hl discover
expect_rc 0
expect_contains "$out" "Codex CLI  hooks: broken"
expect_contains "$out" "MCP servers:"
expect_contains "$out" "(never seen)"
for a in "${ENFORCE_AGENTS[@]}"; do
    cmp -s "$(agent_config "$a")" "$E2E_TMP/before-$a" || fail "discover changed $a's config"
done

e2e_done
