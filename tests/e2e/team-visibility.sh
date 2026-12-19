#!/usr/bin/env bash
# Who sees what on the team server, and the access log. Two laptops sync;
# owners and admins see everything, members their own sessions plus those
# of their projects' repositories, everything else is a 404. Every read
# and export is logged, members can't read the log, and Postgres refuses
# to change it.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/team.sh"
e2e_setup
team_require psql git
team_server_start
team_org other
other_org="$TEAM_ORG"
team_user outsider member
team_org vis
team_user owner owner
team_user admin admin
team_user alice member
team_user bob member
team_user carol member
hls add-project --org "$TEAM_ORG" --id web --name Web --git-repo example.test/acme/web
hls add-project-member --org "$TEAM_ORG" --project web --email "$(team_email alice)"
expect_rc 0

# bob works in a clone of the project's repository, and somewhere private.
repo="$E2E_TMP/work/web"
mkdir -p "$repo/src"
git -C "$repo" init -q
git -C "$repo" remote add origin "https://example.test/acme/web.git"
team_login alice-laptop alice
team_login bob-laptop bob
laptop_transcript alice-laptop sess-vis-alice /tmp/demo-alice "Alice's task" "ls" "alice-output"
laptop_transcript bob-laptop sess-vis-bob-web "$repo/src" "Bob's web task" "ls" "bob-web-output"
laptop_transcript bob-laptop sess-vis-bob-private /tmp/demo-bob "Bob's private task" "ls" "bob-private-output"
for l in alice-laptop bob-laptop; do
    laptop "$l" import
    expect_rc 0
    laptop "$l" sync
    expect_rc 0 "sync $l"
done

sees() { # USER -> sorted session ids it can list
    team_signin "$1"
    team_get "$1" /api/v1/sessions
    jq -r '[.sessions[].id] | sort | join(" ")' <<<"$out"
}
all="sess-vis-alice sess-vis-bob-private sess-vis-bob-web"
[[ "$(sees owner)" == "$all" ]] || fail "owner sees: $(sees owner)"
[[ "$(sees admin)" == "$all" ]] || fail "admin sees: $(sees admin)"
[[ "$(sees bob)" == "sess-vis-bob-private sess-vis-bob-web" ]] || fail "bob sees: $(sees bob)"
[[ "$(sees carol)" == "" ]] || fail "carol sees: $(sees carol)"
[[ "$(sees outsider)" == "" ]] || fail "a member of another org sees: $(sees outsider)"
# alice: her own, plus bob's session in the project's repository.
[[ "$(sees alice)" == "sess-vis-alice sess-vis-bob-web" ]] || fail "alice sees: $(sees alice)"

# Outside a user's view everything is a 404, by id, in search and export.
for path in /api/v1/sessions/sess-vis-bob-private /api/v1/sessions/sess-vis-bob-private/events \
    /api/v1/sessions/sess-vis-bob-private/export /api/v1/sessions/sess-vis-bob-private/decisions; do
    team_get alice "$path"
    [[ "$code" == 404 ]] || fail "alice GET $path: HTTP $code"
    team_get outsider "$path"
    [[ "$code" == 404 ]] || fail "outsider GET $path: HTTP $code"
done
team_get alice "/api/v1/search?q=bob-private-output"
[[ "$(jq '.hits | length' <<<"$out")" == 0 ]] || fail "search shows alice another member's session: $out"
team_get admin "/api/v1/search?q=bob-private-output"
[[ "$(jq '.hits | length' <<<"$out")" -gt 0 ]] || fail "search doesn't find it for an admin: $out"
team_get alice /api/v1/sessions/sess-vis-bob-web/events
[[ "$code" == 200 ]] || fail "alice can't read the project's session: HTTP $code"
team_get alice /api/v1/sessions/sess-vis-alice/export
[[ "$code" == 200 ]] || fail "alice can't export her own session: HTTP $code"
# Another org's member can't switch into this one.
team_post outsider "/api/v1/orgs/$TEAM_ORG/select" '{}'
[[ "$code" == 404 ]] || fail "selecting an org one isn't in: HTTP $code"

# Cross-site requests are refused.
c="$(curl -s -o /dev/null -w '%{http_code}' -b "$E2E_TMP/admin.jar" -H 'Origin: https://evil.example.test' "$TEAM_URL/api/v1/sessions")"
[[ "$c" == 403 ]] || fail "a foreign Origin: HTTP $c"
c="$(curl -s -o /dev/null -w '%{http_code}' -b "$E2E_TMP/admin.jar" -H 'Sec-Fetch-Site: cross-site' "$TEAM_URL/api/v1/sessions")"
[[ "$c" == 403 ]] || fail "Sec-Fetch-Site cross-site: HTTP $c"
c="$(curl -s -o /dev/null -w '%{http_code}' -b "$E2E_TMP/admin.jar" -H "Origin: $TEAM_URL" -d 'x' "$TEAM_URL/api/v1/logout")"
[[ "$c" == 403 ]] || fail "a POST that isn't JSON: HTTP $c"
c="$(curl -s -o /dev/null -w '%{http_code}' "$TEAM_URL/api/v1/sessions")"
[[ "$c" == 401 ]] || fail "no sign-in: HTTP $c"

# The ledger checks out, and a member sees their own device chains.
team_get admin /api/v1/verify
[[ "$(jq -r .ok <<<"$out")" == true ]] || fail "verify: $out"

# The access log: owners and admins only.
team_get alice /api/v1/access-log
[[ "$code" == 403 ]] || fail "a member reads the access log: HTTP $code"
team_get admin /api/v1/access-log
[[ "$code" == 200 ]] || fail "admin access log: HTTP $code"
alice_id="$(team_psql -c "SELECT id FROM glassbox_control.users WHERE email = '$(team_email alice)'")"
log="$out"
jq -e --arg u "$alice_id" '[.entries[] | select(.user_id == $u and .action == "view" and .target == "/api/v1/sessions/sess-vis-bob-web/events")] | length > 0' <<<"$log" >/dev/null ||
    fail "alice's read isn't logged"
jq -e --arg u "$alice_id" '[.entries[] | select(.user_id == $u and .action == "export" and .target == "/api/v1/sessions/sess-vis-alice/export")] | length > 0' <<<"$log" >/dev/null ||
    fail "alice's export isn't logged"
hls access-log --org "$TEAM_ORG" --limit 500
expect_contains "$out" "$alice_id	export	/api/v1/sessions/sess-vis-alice/export"
expect_contains "$out" "approve-device"
# Another org's log holds only its own members' requests.
hls access-log --org "$other_org"
expect_not_contains "$out" "$alice_id"

# Append-only: Postgres refuses to change or delete entries.
team_psql -c "UPDATE glassbox_control.access_log SET action = 'x' WHERE org_id = '$TEAM_ORG'" >/dev/null 2>&1 &&
    fail "an access-log entry could be updated"
team_psql -c "DELETE FROM glassbox_control.access_log WHERE org_id = '$TEAM_ORG'" >/dev/null 2>&1 &&
    fail "an access-log entry could be deleted"
hls access-log --org "$TEAM_ORG" --limit 500
expect_contains "$out" "$alice_id	export"

e2e_done
