#!/usr/bin/env bash
# Write the files web/e2e/evidence.e2e.ts checks in Chromium into OUTDIR:
# good.json (a fresh bundle), tampered.json (an event edited), resigned.json
# (edited, then re-signed by another key), key-id.txt and attacker-id.txt,
# and export.html (a session export with hostile markup and secrets).
# Not a test itself (run-all.sh runs only top-level files).
outdir="$(cd "${1:?usage: evidence-make-bundles.sh OUTDIR}" && pwd)"
source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/evidence.sh"
e2e_setup
ev_bundle sess-browser-1 "$outdir/good.json"
printf '%s\n' "$EV_KEY_ID" >"$outdir/key-id.txt"
ev_tamper "$outdir/good.json" "$outdir/tampered.json" --edit-event-text "nothing happened"
ev_tamper "$outdir/good.json" "$outdir/resigned.json" --edit-event-text "nothing happened" --resign keys >"$outdir/attacker-id.txt"
hl export sess-browser-1 -o "$outdir/export.html"
expect_rc 0
printf '%s\n%s\n' "$EV_AWS_KEY" "$EV_GH_TOKEN" >"$outdir/secrets.txt"
e2e_done
