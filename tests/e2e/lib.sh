#!/usr/bin/env bash
# Shared helpers for the end-to-end tests in tests/e2e/. Each test is a bash
# script named <area>-<flow>.sh that sources this file, runs the real
# `helmlock` binary against a throwaway home and data directory, and exits
# non-zero on failure. Synthetic data only: never real transcripts.
#
#   source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
#   e2e_setup            # temp HOME, data dir, agent dirs; cd into it
#   hl policy test 'cat ~/.ssh/id_rsa'
#   expect_contains "$out" "block"
#
# The binary: $HELMLOCK_BIN, else target/debug/helmlock (built if missing).

set -uo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
E2E_NAME="$(basename "${BASH_SOURCE[1]:-$0}" .sh)"
E2E_FAILS=0

e2e_bin() {
    if [[ -n "${HELMLOCK_BIN:-}" ]]; then
        [[ "$HELMLOCK_BIN" = /* ]] || HELMLOCK_BIN="$E2E_ROOT/$HELMLOCK_BIN"
        return
    fi
    local target="${CARGO_TARGET_DIR:-$E2E_ROOT/target}"
    HELMLOCK_BIN="$target/debug/helmlock"
    if [[ ! -x "$HELMLOCK_BIN" ]]; then
        (cd "$E2E_ROOT" && cargo build -q -p helmlock) || {
            echo "e2e: couldn't build helmlock" >&2
            exit 2
        }
    fi
}

# A fresh, isolated environment: nothing on this machine is read or changed.
e2e_setup() {
    e2e_bin
    E2E_TMP="$(mktemp -d)"
    trap 'e2e_teardown' EXIT
    export HOME="$E2E_TMP/home"
    export USERPROFILE="$HOME"
    export XDG_CONFIG_HOME="$HOME/.config"
    export XDG_DATA_HOME="$HOME/.local/share"
    export HELMLOCK_DATA_DIR="$E2E_TMP/data"
    export HELMLOCK_LOG=error
    export HELMLOCK_CLAUDE_DIR="$HOME/.claude"
    # Claude Code honors this over HOME; never the machine's own.
    export CLAUDE_CONFIG_DIR="$HOME/.claude"
    export CODEX_HOME="$HOME/.codex"
    export GEMINI_CLI_HOME="$HOME"
    export CURSOR_CONFIG_DIR="$HOME/.cursor"
    export COPILOT_HOME="$HOME/.copilot"
    export HELMLOCK_CURSOR_USER_DIR="$HOME/.cursor-user"
    unset HELMLOCK_DATABASE_URL HELMLOCK_SERVER_URL
    mkdir -p "$HOME"
    cd "$E2E_TMP" || exit 2
}

e2e_teardown() {
    # Stop anything this test started in the background.
    jobs -p | xargs -r kill 2>/dev/null
    [[ -n "${E2E_KEEP:-}" ]] && echo "e2e: kept $E2E_TMP" >&2 && return
    rm -rf "$E2E_TMP"
}

# Run helmlock; output in $out, exit code in $rc.
hl() {
    out="$("$HELMLOCK_BIN" "$@" 2>&1)"
    rc=$?
}

fail() {
    echo "FAIL [$E2E_NAME] $*" >&2
    E2E_FAILS=$((E2E_FAILS + 1))
}

expect_rc() { [[ "$rc" == "$1" ]] || fail "expected exit $1, got $rc: ${2:-} ${out:0:400}"; }
expect_contains() { [[ "$1" == *"$2"* ]] || fail "expected to find '$2' in: ${1:0:400}"; }
expect_not_contains() { [[ "$1" != *"$2"* ]] || fail "didn't expect '$2' in: ${1:0:400}"; }

# A free localhost port.
free_port() {
    python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])' 2>/dev/null \
        || echo $((20000 + RANDOM % 20000))
}

# Wait until a command succeeds (default 15 s).
wait_for() {
    local deadline=$((SECONDS + ${2:-15}))
    until eval "$1" >/dev/null 2>&1; do
        ((SECONDS < deadline)) || return 1
        sleep 0.2
    done
}

# Call at the end of every test.
e2e_done() {
    if ((E2E_FAILS > 0)); then
        echo "e2e $E2E_NAME: $E2E_FAILS failure(s)" >&2
        exit 1
    fi
    echo "e2e $E2E_NAME: ok"
}
