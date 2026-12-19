#!/usr/bin/env bash
# Every team-mode endpoint in docs/api.md on a real `helmlock server run`
# (Postgres): sign-in and its rate limit, organization selection, roles,
# the access log, device login (RFC 8628) end to end, sync, team policy,
# exemptions, team approvals, device revocation, and the request rules.
# Needs a Postgres database it may write to: HELMLOCK_E2E_PG_URL or
# HELMLOCK_TEST_PG_URL (libpq key=value). Each run uses its own
# organization and users, so a shared database is fine.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/evidence.sh"
pg="${HELMLOCK_E2E_PG_URL:-${HELMLOCK_TEST_PG_URL:-}}"
if [[ -z "$pg" ]]; then
    echo "skip: evidence-api-team needs Postgres (set HELMLOCK_E2E_PG_URL or HELMLOCK_TEST_PG_URL)"
    exit 0
fi
e2e_setup
export HELMLOCK_DATABASE_URL="$pg" HELMLOCK_MASTER_KEY_FILE="$E2E_TMP/master.key"

sfx="$(python3 -I -c 'import secrets;print(secrets.token_hex(4))')"
ORG="ev$sfx"
ADMIN="admin-$sfx@example.test"
MEMBER="member-$sfx@example.test"
PW="e2e only, not a secret"
srv() { out="$("$HELMLOCK_BIN" server "$@" 2>&1)" || fail "server $*: $out"; }
srv init-key "$HELMLOCK_MASTER_KEY_FILE"
srv add-org "$ORG" --name "Evidence $sfx"
srv add-org "${ORG}b" --name "Evidence B $sfx"
out="$(printf '%s\n' "$PW" | "$HELMLOCK_BIN" server add-user --email "$ADMIN" --name Admin 2>&1)" || fail "add-user: $out"
out="$(printf '%s\n' "$PW" | "$HELMLOCK_BIN" server add-user --email "$MEMBER" --name Member 2>&1)" || fail "add-user: $out"
srv add-member --org "$ORG" --email "$ADMIN" --role admin
srv add-member --org "$ORG" --email "$MEMBER" --role member

PORT="$(free_port)"
B="http://127.0.0.1:$PORT"
"$HELMLOCK_BIN" server run --listen "127.0.0.1:$PORT" --public-url "$B" >team.log 2>&1 &
wait_for "curl -s -o /dev/null '$B/api/v1/me'" 60 || {
    fail "the team server didn't start: $(head -c 2000 team.log)"
    e2e_done
}

JSON='Content-Type: application/json'
# call [curl args...] URL-PATH: body in $out, status in $code.
call() {
    local path="${*: -1}"
    out="$(curl -s -m 10 -w '\n%{http_code}' "${@:1:$#-1}" "$B$path")"
    code="${out##*$'\n'}"
    out="${out%$'\n'*}"
}
# post JAR PATH BODY: a same-origin JSON POST, signed in with JAR.
post() { call -b "$1" -c "$1" -X POST -H "Origin: $B" -H "$JSON" -d "$3" "$2"; }
check() { [[ "$(ev_json "$1")" == true ]] || fail "$2: $out"; }
login() { # jar email password
    call -c "$1" -X POST -H "Origin: $B" -H "$JSON" -d "$(printf '{"email":"%s","password":"%s"}' "$2" "$3")" /api/v1/login
}

# --- Without a sign-in -----------------------------------------------------------------
for path in /api/v1/me /api/v1/sessions /api/v1/meta /api/v1/overview /api/v1/access-log /api/v1/devices \
    /api/v1/team/approvals '/api/v1/device/pending?code=AAAA-BBBB' /api/v1/search?q=abc; do
    call "$path"
    expect_code 401 "no sign-in, GET $path"
done
for path in /api/v1/policy /api/v1/policy/key /api/v1/device/approvals/apr-x; do
    call "$path"
    expect_code 401 "no device token, GET $path"
    call -H "Authorization: Bearer gbxd_wrong" "$path"
    expect_code 401 "wrong device token, GET $path"
done
call -X POST -H "$JSON" -H "Authorization: Bearer gbxd_wrong" -d '{"tables":{},"blobs":{}}' /api/v1/sync
expect_code 401 "sync with a wrong token"

# --- Sign-in ------------------------------------------------------------------------------
login wrong.jar "$ADMIN" "not the password"
expect_code 401 "wrong password"
login admin.jar "$ADMIN" "$PW"
expect_code 200 "admin sign-in"
check 'sorted(j) == ["orgs", "user"] and j["orgs"] == [{"org_id": "'"$ORG"'", "org_name": "Evidence '"$sfx"'", "role": "admin"}]' "login body"
grep -qE "helmlock_team[[:space:]]" admin.jar || fail "no helmlock_team cookie"
grep -q '#HttpOnly_127.0.0.1' admin.jar || fail "the team cookie isn't HttpOnly"
call -b admin.jar /api/v1/me
expect_code 200 me
check 'sorted(j) == ["org", "orgs", "user"] and j["org"] == "'"$ORG"'"' "me (one org: selected)"
# POST rules: JSON with our Origin, else 403.
call -X POST -H "$JSON" -d "$(printf '{"email":"%s","password":"%s"}' "$ADMIN" "$PW")" /api/v1/login
expect_code 403 "login without Origin"
call -X POST -H "Origin: $B" -d "$(printf '{"email":"%s","password":"%s"}' "$ADMIN" "$PW")" /api/v1/login
expect_code 403 "login without JSON"
call -X POST -H "Origin: https://evil.example.com" -H "$JSON" -d '{}' /api/v1/login
expect_code 403 "login from another origin"
call -b admin.jar -H "Origin: https://evil.example.com" /api/v1/me
expect_code 403 "GET from another origin"
call -b admin.jar -H "Sec-Fetch-Site: cross-site" /api/v1/me
expect_code 403 "cross-site GET"
h="$(curl -s -D - -o /dev/null -b admin.jar "$B/api/v1/sessions" | tr -d '\r' | tr '[:upper:]' '[:lower:]')"
for want in "content-security-policy: default-src 'self'" "x-content-type-options: nosniff" "x-frame-options: deny" \
    "referrer-policy: no-referrer" "cache-control: no-store"; do
    [[ "$h" == *"$want"* ]] || fail "team headers: missing '$want'"
done

# --- The read API, scoped to the organization -----------------------------------------------
for path in /api/v1/meta /api/v1/sessions /api/v1/overview /api/v1/risks /api/v1/risks/summary /api/v1/controls \
    /api/v1/inventory /api/v1/files /api/v1/integrity /api/v1/search?q=abc /api/v1/verify; do
    call -b admin.jar "$path"
    expect_code 200 "team GET $path"
done
call -b admin.jar /api/v1/sessions
check 'j == {"sessions": []}' "no sessions yet"
call -b admin.jar /api/v1/integrity
check 'j == []' "team integrity is empty"
for path in /api/v1/sessions/no-such /api/v1/sessions/no-such/events /api/v1/sessions/no-such/decisions \
    /api/v1/events/no-such/chain '/api/v1/sessions/no-such/export?format=json'; do
    call -b admin.jar "$path"
    expect_code 404 "team GET $path"
done
call -b admin.jar /api/v1/approvals
expect_code 404 "local approvals on the team server"
call -b admin.jar '/api/v1/simulate?rule=secret-read.ssh&decision=block'
expect_code 404 "simulate on the team server"

# Organizations: selecting one you aren't in is 404; the access log is for admins.
post admin.jar "/api/v1/orgs/${ORG}b/select" '{}'
expect_code 404 "select another organization"
post admin.jar "/api/v1/orgs/$ORG/select" '{}'
expect_code 204 "select own organization"
call -b admin.jar /api/v1/access-log
expect_code 200 "admin access log"
check 'j["entries"] and sorted(j["entries"][0]) == ["action", "target", "ts", "user_id"] and any(e["target"] == "/api/v1/sessions" for e in j["entries"])' "access log entries"
check '[e["ts"] for e in j["entries"]] == sorted([e["ts"] for e in j["entries"]], reverse=True)' "access log newest first"
login member.jar "$MEMBER" "$PW"
expect_code 200 "member sign-in"
call -b member.jar /api/v1/access-log
expect_code 403 "member access log"
call -b member.jar /api/v1/team/approvals
expect_code 403 "member team approvals"
call -b member.jar /api/v1/sessions
expect_code 200 "member reads"

# --- Device login (RFC 8628) ------------------------------------------------------------------
call -X POST -H "$JSON" -d '{"name":"laptop-e2e"}' /api/v1/device/code
expect_code 200 "device code"
check 'sorted(j) == ["device_code", "expires_in", "interval", "user_code", "verification_uri", "verification_uri_complete"]' "device code fields"
dcode="$(ev_json 'j["device_code"]')"
ucode="$(ev_json 'j["user_code"]')"
check 'j["verification_uri_complete"].endswith("'"$ucode"'") and j["verification_uri"].startswith("'"$B"'")' "verification URIs"
call -X POST -H "Origin: https://evil.example.com" -H "$JSON" -d '{"name":"x"}' /api/v1/device/code
expect_code 403 "device code from another origin"
call -X POST -H "$JSON" -d "{\"device_code\":\"$dcode\"}" /api/v1/device/token
expect_code 400 "token before approval"
check 'j == {"error": "authorization_pending"}' "pending"
call -b admin.jar "/api/v1/device/pending?code=$ucode"
check 'j == {"device_name": "laptop-e2e"}' "device pending"
call -b admin.jar "/api/v1/device/pending?code=ZZZZ-ZZZZ"
expect_code 404 "unknown user code"
post admin.jar /api/v1/device/approve '{"user_code":"ZZZZ-ZZZZ","approve":true}'
expect_code 404 "approve an unknown code"
call -b admin.jar -X POST -H "$JSON" -d "{\"user_code\":\"$ucode\",\"approve\":true}" /api/v1/device/approve
expect_code 403 "approve without Origin"
post admin.jar /api/v1/device/approve "{\"user_code\":\"$ucode\",\"approve\":true}"
expect_code 204 "approve the device"
call -X POST -H "$JSON" -d "{\"device_code\":\"$dcode\"}" /api/v1/device/token
expect_code 200 "token after approval"
check 'sorted(j) == ["access_token", "device_id", "org", "token_type"] and j["token_type"] == "Bearer" and j["org"] == "'"$ORG"'"' "token fields"
TOKEN="$(ev_json 'j["access_token"]')"
DEVICE="$(ev_json 'j["device_id"]')"
call -X POST -H "$JSON" -d "{\"device_code\":\"$dcode\"}" /api/v1/device/token
[[ "$code" == 400 && "$out" != *access_token* ]] || fail "the token was handed out twice: $code $out"
# A denied request.
call -X POST -H "$JSON" -d '{"name":"denied-e2e"}' /api/v1/device/code
dcode2="$(ev_json 'j["device_code"]')"
post admin.jar /api/v1/device/approve "{\"user_code\":\"$(ev_json 'j["user_code"]')\",\"approve\":false}"
expect_code 204 "deny a device"
call -X POST -H "$JSON" -d "{\"device_code\":\"$dcode2\"}" /api/v1/device/token
check 'j == {"error": "access_denied"}' "denied device token"
call -b admin.jar /api/v1/devices
check 'any(d["id"] == "'"$DEVICE"'" and d["name"] == "laptop-e2e" and d["revoked_at"] is None and sorted(d) == ["created_at", "id", "last_seen_at", "name", "org_id", "revoked_at"] for d in j["devices"])' "devices list"
call -b member.jar /api/v1/devices
check 'j["devices"] == []' "another user's devices are not listed"

# --- Called by the device ----------------------------------------------------------------------
AUTH="Authorization: Bearer $TOKEN"
call -H "$AUTH" /api/v1/policy/key
expect_code 200 "policy key"
check 'sorted(j) == ["fingerprint", "org", "public_key"] and j["org"] == "'"$ORG"'"' "policy key fields"
call -H "$AUTH" /api/v1/policy
expect_code 204 "no policy published yet"
call -X POST -H "$AUTH" -H "$JSON" -d '{"tables":{},"blobs":{}}' /api/v1/sync
expect_code 200 "empty sync"
check 'j["org"] == "'"$ORG"'" and {"rows", "blobs", "refused"} <= set(j["stats"])' "sync answer"
call -X POST -H "$AUTH" -H "$JSON" -d '{"tables":{"no_such_table":[{}]},"blobs":{}}' /api/v1/sync
expect_code 400 "sync of an unknown table"
call -X POST -H "$AUTH" -H "$JSON" -d '{"tables":{},"blobs":{"00":"x"}}' /api/v1/sync
expect_code 400 "sync of a blob that doesn't hash to its key"
until_ms="$(python3 -I -c 'import time;print(int(time.time()*1000) + 7*86400000)')"
call -X POST -H "$AUTH" -H "$JSON" -d "{\"rule\":\"secret-read.ssh\",\"until\":$until_ms,\"reason\":\"e2e\"}" /api/v1/exemptions
expect_code 201 "exemption request"
check 'sorted(j) == ["id"]' "exemption answer"
call -X POST -H "$AUTH" -H "$JSON" -d "{\"rule\":\"no-such-rule\",\"until\":$until_ms,\"reason\":\"e2e\"}" /api/v1/exemptions
expect_code 400 "exemption for an unknown rule"
call -X POST -H "$AUTH" -H "$JSON" -d "{\"rule\":\"secret-read.ssh\",\"until\":$until_ms,\"reason\":\"\"}" /api/v1/exemptions
expect_code 400 "exemption without a reason"
call -X POST -H "$AUTH" -H "$JSON" -d "{\"rule\":\"secret-read.ssh\",\"until\":$((until_ms + 100 * 86400000)),\"reason\":\"e2e\"}" /api/v1/exemptions
expect_code 400 "exemption over 90 days"
call -X POST -H "$AUTH" -H "$JSON" -d '{}' /api/v1/device/approvals
expect_code 422 "a team approval request missing its fields"
call -X POST -H "$AUTH" -H "$JSON" -d 'not json' /api/v1/device/approvals
expect_code 400 "a team approval request that isn't JSON"
call -H "$AUTH" /api/v1/device/approvals/apr-none
expect_code 204 "answer to an unknown team approval"

# Team approvals, from the browser.
call -b admin.jar /api/v1/team/approvals
expect_code 200 "team approvals"
check 'sorted(j) == ["approvals", "me"]' "team approvals fields"
post admin.jar /api/v1/team/approvals/apr-none '{"verdict":"approved","scope":"once","automated":false}'
expect_code 409 "answer an unknown team approval"
post admin.jar /api/v1/team/approvals/apr-none '{"verdict":"approved","scope":"once","automated":true}'
expect_code 403 "automated team answer"

# --- Revocation and sign-out ---------------------------------------------------------------------
post member.jar "/api/v1/devices/$DEVICE/revoke" '{}'
expect_code 404 "revoke another user's device"
call -X POST -H "$AUTH" /api/v1/device/logout
expect_code 403 "device logout without a JSON body (every POST is JSON)"
call -X POST -H "$AUTH" -H "$JSON" -d '{}' /api/v1/device/logout
expect_code 204 "device logout"
call -H "$AUTH" /api/v1/policy/key
expect_code 401 "revoked device token"
post admin.jar "/api/v1/devices/$DEVICE/revoke" '{}'
[[ "$code" == 204 || "$code" == 404 ]] || fail "revoke an already revoked device: $code"
post admin.jar /api/v1/logout '{}'
expect_code 204 "logout"
call -b admin.jar /api/v1/me
expect_code 401 "after logout"

# Repeated failures are rate-limited.
for _ in $(seq 1 12); do login none.jar "nobody-$sfx@example.test" wrong; done
expect_code 429 "repeated failed sign-ins"

e2e_done
