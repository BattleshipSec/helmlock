#!/usr/bin/env bash
# Run every end-to-end test (tests/e2e/<area>-<flow>.sh); a pattern narrows
# them: `tests/e2e/run-all.sh enforce`.
set -uo pipefail
dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
pass=0 failed=()
for t in "$dir"/*-*.sh; do
    [[ "$(basename "$t")" == run-all.sh ]] && continue
    [[ -n "${1:-}" && "$(basename "$t")" != *"$1"* ]] && continue
    if bash "$t"; then pass=$((pass + 1)); else failed+=("$(basename "$t")"); fi
done
echo "e2e: $pass passed, ${#failed[@]} failed"
((${#failed[@]} == 0)) || { printf '  failed: %s\n' "${failed[@]}"; exit 1; }
