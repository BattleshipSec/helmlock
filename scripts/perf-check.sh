#!/usr/bin/env bash
# Measure helmlock at scale on a synthetic history: the first import, then
# the API endpoints the UI loads. Nothing on this machine is read or changed
# (HOME, the data directory and every agent directory are temp dirs).
#
#   cargo build --release -p helmlock --bins --examples
#   scripts/perf-check.sh [--sessions 5000] [--target-dir target]
#
# Prints the import time and, per endpoint, the median of 5 requests.

set -euo pipefail

sessions=5000
target="${CARGO_TARGET_DIR:-target}"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --sessions) sessions="$2"; shift 2 ;;
        --target-dir) target="$2"; shift 2 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
bin="$target/release/helmlock"
gen="$target/release/examples/gen_history"
for f in "$bin" "$gen"; do
    [[ -x "$f" ]] || { echo "missing $f: cargo build --release -p helmlock --bins --examples" >&2; exit 2; }
done

tmp="$(mktemp -d)"
pid=""
cleanup() {
    [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || true
    rm -rf "$tmp"
}
trap cleanup EXIT
mkdir -p "$tmp/home"
run() {
    env -i PATH="$PATH" HOME="$tmp/home" HELMLOCK_DATA_DIR="$tmp/data" HELMLOCK_LOG=error \
        HELMLOCK_CLAUDE_DIR="$tmp/home/.claude" "$@"
}

"$gen" "$tmp/projects" --sessions "$sessions"
start=$(date +%s.%N)
run "$bin" import --path "$tmp/projects" | tail -2
end=$(date +%s.%N)
awk -v a="$start" -v b="$end" 'BEGIN { printf "first import: %.1f s\n", b - a }'
start=$(date +%s.%N)
run "$bin" import --path "$tmp/projects" | tail -1
end=$(date +%s.%N)
awk -v a="$start" -v b="$end" 'BEGIN { printf "second import (nothing new): %.1f s\n", b - a }'

port=$((20000 + RANDOM % 20000))
run "$bin" up --no-open --no-otlp --port "$port" >"$tmp/up.log" 2>&1 &
pid=$!
link=""
for _ in $(seq 1 300); do
    link="$(grep -oE "http://127\.0\.0\.1:$port/auth\?t=[A-Za-z0-9_-]+" "$tmp/up.log" | head -1 || true)"
    [[ -n "$link" ]] && break
    sleep 0.2
done
[[ -n "$link" ]] || { echo "helmlock up didn't print a sign-in link:" >&2; cat "$tmp/up.log" >&2; exit 1; }
curl -s -o /dev/null -c "$tmp/jar" "$link"

printf '\n| endpoint | median of 5 (ms) | bytes |\n|---|---|---|\n'
for ep in \
    "/api/v1/overview" \
    "/api/v1/overview?days=0" \
    "/api/v1/sessions?limit=10000" \
    "/api/v1/risks" \
    "/api/v1/risks/summary" \
    "/api/v1/search?q=cargo" \
    "/api/v1/search?q=.env%20risk%3Ahigh" \
    "/api/v1/files" \
    "/api/v1/inventory" \
    "/api/v1/controls" \
    "/api/v1/sessions/gen-00042/events?limit=50000"; do
    times=()
    size=0
    for _ in 1 2 3 4 5; do
        read -r t s code < <(curl -s -o /dev/null -b "$tmp/jar" -w '%{time_total} %{size_download} %{http_code}\n' "http://127.0.0.1:$port$ep")
        [[ "$code" == 200 ]] || { echo "$ep: HTTP $code" >&2; exit 1; }
        times+=("$(awk -v t="$t" 'BEGIN { print t * 1000 }')")
        size="$s"
    done
    median="$(printf '%s\n' "${times[@]}" | sort -n | sed -n 3p)"
    printf '| `%s` | %.0f | %s |\n' "$ep" "$median" "$size"
done
