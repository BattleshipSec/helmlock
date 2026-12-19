#!/usr/bin/env bash
# The team server's Docker image and compose stack end to end
# (scripts/compose-e2e.sh: two laptops log in and sync, each user sees only
# what they should, and a team approval round trip). Needs a running
# Docker daemon; skips without one, and in GitHub Actions, where the
# docker job runs the same script.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
    # Building the image takes minutes; CI's docker job already runs it.
    echo "skip: $E2E_NAME runs in CI's docker job (scripts/compose-e2e.sh), not in the e2e step"
    exit 0
fi
if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
    echo "skip: $E2E_NAME needs a running Docker daemon (CI's docker job runs scripts/compose-e2e.sh)"
    exit 0
fi
for t in docker curl jq openssl; do
    command -v "$t" >/dev/null 2>&1 || { echo "skip: $E2E_NAME needs $t"; exit 0; }
done
if ! docker compose version >/dev/null 2>&1; then
    echo "skip: $E2E_NAME needs the docker compose plugin"
    exit 0
fi
bash "$E2E_ROOT/scripts/compose-e2e.sh" || fail "scripts/compose-e2e.sh failed"
e2e_done
