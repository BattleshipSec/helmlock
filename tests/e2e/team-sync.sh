#!/usr/bin/env bash
# `helmlock sync`: only redacted data reaches the team server (Postgres and
# the API), a second sync sends nothing, and an interrupted sync (the
# server going away mid-run, or a reply lost after the server stored the
# batch) resumes without duplicates. Faults come from a loopback proxy.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/team.sh"
e2e_setup
team_require psql
team_server_start
team_org sync
team_user dev member
team_proxy_start
LOGIN_URL="$PROXY_URL" team_login lap dev

# Secret-shaped values, built at runtime from parts.
rand() { LC_ALL=C tr -dc "$1" </dev/urandom | head -c "$2"; }
aws="AKIA""$(rand 'A-Z2-7' 16)"
gh="ghp_""$(rand 'A-Za-z0-9' 36)"
pem_body="$(rand 'A-Za-z0-9' 64)"
pem="-----BEGIN ""RSA PRIVATE KEY-----"$'\n'"$pem_body"$'\n'"-----END ""RSA PRIVATE KEY-----"
marker="plain-marker-$TEAM_TAG"
padding="$(printf 'line of ordinary output %.0s\n' {1..300})"

laptop_transcript lap sess-sync-secret /tmp/demo "Deploy with key $aws please" \
    "export AWS_ACCESS_KEY_ID=$aws GH_TOKEN=$gh" "$marker token=$gh"$'\n'"$pem"$'\n'"$padding"
# Enough events for several batches (500 events each).
laptop_transcript lap sess-sync-bulk /tmp/demo "List the files" "ls -la" "total 0" 400
laptop lap import
expect_rc 0
db="$(laptop_data lap)/helmlock.db"
local_events="$(python3 -I -c 'import sqlite3,sys; print(sqlite3.connect(sys.argv[1]).execute("SELECT count(*) FROM events").fetchone()[0])' "$db")"
((local_events > 500)) || fail "expected over 500 local events (two batches), got $local_events"
# The secrets are in the laptop's raw records (sanity check of the setup).
grep -q "$gh" "$E2E_TMP"/laptops/lap/home/.claude/projects/*/sess-sync-secret.jsonl || fail "setup: no secret in the transcript"

schema="org_$TEAM_ORG"
srv_events() { team_psql -c "SELECT count(*) || ' ' || count(DISTINCT id) FROM \"$schema\".events"; }

# 1. The server goes away after the first batch: sync fails, keeps its place.
echo '{"sync_pass": 1}' >"$E2E_TMP/proxy.json"
laptop lap sync
expect_rc 1
expect_contains "$out" "resume from the same point"
[[ "$(grep -c '^forwarded' "$E2E_TMP/proxy.log")" == 1 ]] || fail "expected one forwarded batch: $(cat "$E2E_TMP/proxy.log")"
[[ -f "$(laptop_data lap)/sync.json" ]] || fail "no saved sync position after an accepted batch"
read -r after1 _ <<<"$(srv_events)"
((after1 > 0 && after1 < local_events)) || fail "after one batch the server has $after1 of $local_events events"
first_size="$(awk '/^forwarded/ {print $2; exit}' "$E2E_TMP/proxy.log")"

# 2. The server stores a batch but the reply is lost: the resend is harmless.
echo '{"sync_drop": 1}' >"$E2E_TMP/proxy.json"
: >"$E2E_TMP/proxy.log"
laptop lap sync
expect_rc 1
expect_contains "$out" "HTTP 502"
dropped_size="$(awk '/^dropped/ {print $2; exit}' "$E2E_TMP/proxy.log")"
[[ "$dropped_size" != "$first_size" ]] || fail "the resumed sync resent the first batch"

# 3. Back online: everything arrives exactly once.
echo '{}' >"$E2E_TMP/proxy.json"
: >"$E2E_TMP/proxy.log"
laptop lap sync
expect_rc 0
expect_contains "$out" "Synced"
first_resent="$(awk '/^forwarded/ {print $2; exit}' "$E2E_TMP/proxy.log")"
[[ "$first_resent" == "$dropped_size" ]] || fail "the lost batch wasn't resent first ($first_resent vs $dropped_size)"
read -r total distinct <<<"$(srv_events)"
[[ "$total" == "$local_events" ]] || fail "the server has $total events, the laptop $local_events"
[[ "$total" == "$distinct" ]] || fail "duplicate events on the server: $total rows, $distinct ids"
n="$(team_psql -c "SELECT count(*) FROM \"$schema\".sessions")"
[[ "$n" == 2 ]] || fail "expected 2 sessions on the server, got $n"

# 4. Nothing new: nothing is sent.
: >"$E2E_TMP/proxy.log"
laptop lap sync
expect_rc 0
expect_contains "$out" "Synced 0 rows"
[[ ! -s "$E2E_TMP/proxy.log" ]] || fail "a sync with nothing new uploaded: $(cat "$E2E_TMP/proxy.log")"
read -r total _ <<<"$(srv_events)"
[[ "$total" == "$local_events" ]] || fail "a repeat sync changed the server ($total)"

# 5. New activity: only the new session is sent.
laptop_transcript lap sess-sync-late /tmp/demo "One more" "pwd" "/tmp/demo"
laptop lap import
laptop lap sync
expect_rc 0
expect_not_contains "$out" "Synced 0 rows"
n="$(team_psql -c "SELECT count(*) FROM \"$schema\".sessions")"
[[ "$n" == 3 ]] || fail "expected 3 sessions after new activity, got $n"

# The server decides the owner.
dev_id="$(team_psql -c "SELECT id FROM glassbox_control.users WHERE email = '$(team_email dev)'")"
owners="$(team_psql -c "SELECT DISTINCT user_id FROM \"$schema\".sessions")"
[[ "$owners" == "$dev_id" ]] || fail "sessions aren't owned by the device's user: $owners"

# Redacted only: no secret anywhere in the organization's schema or the
# control plane, as text or inside encrypted blobs' neighbours.
dump="$E2E_TMP/pg-dump.txt"
: >"$dump"
for t in $(team_psql -c "SELECT table_schema || '.' || table_name FROM information_schema.tables WHERE table_schema IN ('$schema', 'glassbox_control')"); do
    team_psql -c "SELECT t::text FROM ${t%%.*}.\"${t#*.}\" t" >>"$dump" 2>/dev/null
done
[[ -s "$dump" ]] || fail "dumped nothing from Postgres"
grep -q "sess-sync-secret" "$dump" || fail "the dump doesn't hold the synced session"
grep -qF "[REDACTED:aws-access-key]" "$dump" || fail "no redaction marker in Postgres"
for s in "$aws" "$gh" "$pem_body"; do
    grep -qF "$s" "$dump" && fail "a secret reached Postgres (${s:0:4}…)"
done
# Full outputs are stored encrypted: the plain marker is only in previews.
blob_hits="$(team_psql -c "SELECT count(*) FROM \"$schema\".blobs WHERE position(convert_to('$marker', 'UTF8') in data) > 0" 2>&1)"
[[ "$blob_hits" == 0 ]] || fail "a full output is stored in plain text ($blob_hits)"
nblobs="$(team_psql -c "SELECT count(*) FROM \"$schema\".blobs")"
((nblobs > 0)) || fail "the long output's full text wasn't synced"

# And through the API, as the developer reads it.
team_signin dev
for path in /api/v1/sessions /api/v1/sessions/sess-sync-secret \
    /api/v1/sessions/sess-sync-secret/events "/api/v1/search?q=token" \
    /api/v1/sessions/sess-sync-secret/export "/api/v1/sessions/sess-sync-secret/export?format=json"; do
    team_get dev "$path"
    [[ "$code" == 200 ]] || fail "GET $path: HTTP $code"
    for s in "$aws" "$gh" "$pem_body"; do
        [[ "$out" == *"$s"* ]] && fail "a secret is served by $path (${s:0:4}…)"
    done
done
team_get dev /api/v1/sessions/sess-sync-secret/events
expect_contains "$out" "$marker"
raw="$(jq -c '[.events[].raw // empty | select(.line != null)] | length' <<<"$out")"
[[ "$raw" == 0 ]] || fail "raw transcript lines reached the server"

e2e_done
