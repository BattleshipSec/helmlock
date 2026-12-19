#!/usr/bin/env bash
# Run every end-to-end test (tests/e2e/<area>-<flow>.sh); a pattern narrows
# them: `tests/e2e/run-all.sh enforce`. Tests listed in nightly.txt run only
# with E2E_NIGHTLY=1.
set -uo pipefail
dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
nightly="$(grep -v '^#' "$dir/nightly.txt" 2>/dev/null)"
pass=0 skipped=0 failed=()
for t in "$dir"/*-*.sh; do
    name="$(basename "$t" .sh)"
    [[ "$name" == run-all ]] && continue
    [[ -n "${1:-}" && "$name" != *"$1"* ]] && continue
    if [[ "${E2E_NIGHTLY:-}" != 1 ]] && grep -qxF "$name" <<<"$nightly"; then
        skipped=$((skipped + 1))
        continue
    fi
    if bash "$t"; then pass=$((pass + 1)); else failed+=("$name"); fi
done
echo "e2e: $pass passed, ${#failed[@]} failed, $skipped nightly-only skipped"
((${#failed[@]} == 0)) || { printf '  failed: %s\n' "${failed[@]}"; exit 1; }
