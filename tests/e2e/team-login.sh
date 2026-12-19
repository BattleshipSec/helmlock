#!/usr/bin/env bash
# `helmlock login` / `logout`: the device authorization flow against a real
# team server. Approve and deny in the browser (through the endpoints the
# /device page uses), one-time codes, the saved token and pinned policy
# key, the organization choice, revocation, and logout.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/team.sh"
e2e_setup
team_require
team_server_start
team_org login
first_org="$TEAM_ORG"
team_user dev member
team_org other
team_user solo member

# URLs: https, or http on loopback only.
laptop lap login "http://example.test"
expect_rc 1
expect_contains "$out" "must use https://"
laptop lap login "ftp://example.test"
expect_rc 1
expect_contains "$out" "must start with https://"
laptop lap login "https://user@example.test"
expect_rc 1
expect_contains "$out" "invalid server URL"

# A user in two organizations must choose one before approving.
hls add-member --org "$first_org" --email "$(team_email solo)" --role member
team_login_start lap
expect_contains "$(cat "$LOGIN_LOG")" "$TEAM_URL/device"
team_signin solo
team_get solo "/api/v1/device/pending?code=$LOGIN_CODE"
[[ "$code" == 200 ]] || fail "pending: HTTP $code $out"
# The default name doesn't reveal the hostname.
expect_contains "$out" "helmlock on linux"
expect_not_contains "$out" "$(hostname)"
team_post solo /api/v1/device/approve "{\"user_code\":\"$LOGIN_CODE\",\"approve\":true}"
[[ "$code" == 409 ]] || fail "approving without an organization: HTTP $code $out"
team_post solo "/api/v1/orgs/$TEAM_ORG/select" '{}'
[[ "$code" == 204 ]] || fail "select org: HTTP $code $out"
team_post solo /api/v1/device/approve "{\"user_code\":\"$LOGIN_CODE\",\"approve\":true}"
[[ "$code" == 204 ]] || fail "approve: HTTP $code $out"
# A code works once.
team_post solo /api/v1/device/approve "{\"user_code\":\"$LOGIN_CODE\",\"approve\":true}"
[[ "$code" == 404 ]] || fail "a used code: HTTP $code"
wait "$LOGIN_PID" || fail "login failed: $(cat "$LOGIN_LOG")"
login_out="$(cat "$LOGIN_LOG")"
expect_contains "$login_out" "Logged in to $TEAM_URL (organization $TEAM_ORG)"

# The token is private, for the chosen organization, with the key pinned.
team_json="$(laptop_data lap)/team.json"
[[ "$(stat -c %a "$team_json")" == 600 ]] || fail "team.json isn't mode 600"
[[ "$(jq -r .org "$team_json")" == "$TEAM_ORG" ]] || fail "wrong org in team.json"
token="$(jq -r .token "$team_json")"
[[ "$token" == gbxd_* ]] || fail "unexpected token shape"
hls policy key --org "$TEAM_ORG"
key="$(head -1 <<<"$out")"
fp="$(sed -n 's/^fingerprint //p' <<<"$out")"
[[ "$(jq -r .policy_key "$team_json")" == "$key" ]] || fail "login didn't pin the org's policy key"
expect_contains "$login_out" "Pinned the organization's policy key $fp"
# Only a hash of the token is stored on the server.
if command -v psql >/dev/null 2>&1; then
    n="$(team_psql -c "SELECT count(*) FROM glassbox_control.devices WHERE token_hash = '$token'")"
    [[ "$n" == 0 ]] || fail "the server stores the raw device token"
    dump="$(team_psql -c "SELECT d::text FROM glassbox_control.devices d WHERE org_id = '$TEAM_ORG'")"
    expect_not_contains "$dump" "$token"
fi

# The device is listed for its user, with the chosen organization.
team_get solo /api/v1/devices
device="$(jq -r --arg o "$TEAM_ORG" '[.devices[] | select(.org_id == $o)][0].id' <<<"$out")"
[[ -n "$device" && "$device" != null ]] || fail "the device isn't listed: $out"

# Logging in twice is refused.
laptop lap login "$TEAM_URL"
expect_rc 1
expect_contains "$out" "already logged in"

# A denied login fails clearly and saves nothing.
team_login_start denied "denied laptop"
team_signin dev
team_post dev /api/v1/device/approve "{\"user_code\":\"$LOGIN_CODE\",\"approve\":false}"
[[ "$code" == 204 ]] || fail "deny: HTTP $code $out"
wait "$LOGIN_PID" && fail "a denied login succeeded"
expect_contains "$(cat "$LOGIN_LOG")" "the login was denied"
[[ ! -e "$(laptop_data denied)/team.json" ]] || fail "a denied login saved a token"

# An unknown code can't be approved; another user can't see the device.
team_post dev /api/v1/device/approve '{"user_code":"BCDF-GHJK","approve":true}'
[[ "$code" == 404 ]] || fail "unknown code: HTTP $code"
team_get dev /api/v1/devices
expect_not_contains "$out" "$device"
team_post dev "/api/v1/devices/$device/revoke" '{}'
[[ "$code" == 404 ]] || fail "revoking someone else's device: HTTP $code"

# The device works until its user revokes it in the browser.
laptop lap sync
expect_rc 0
team_post solo "/api/v1/devices/$device/revoke" '{}'
[[ "$code" == 204 ]] || fail "revoke: HTTP $code $out"
laptop lap sync
expect_rc 1
expect_contains "$out" "access was revoked"

# Logout forgets the token even when the server already revoked it.
laptop lap logout
expect_rc 0
expect_contains "$out" "Logged out"
[[ ! -e "$team_json" ]] || fail "logout left team.json"
laptop lap logout
expect_contains "$out" "Not logged in"

# A fresh login, then logout revokes it on the server.
team_login lap2 dev
token2="$(jq -r .token "$(laptop_data lap2)/team.json")"
code2="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $token2" "$TEAM_URL/api/v1/policy/key")"
[[ "$code2" == 200 ]] || fail "a fresh token is refused: HTTP $code2"
laptop lap2 logout
expect_contains "$out" "Revoked this computer's access"
code2="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $token2" "$TEAM_URL/api/v1/policy/key")"
[[ "$code2" == 401 ]] || fail "a logged-out token still works: HTTP $code2"
laptop lap2 sync
expect_rc 1
expect_contains "$out" "not logged in"

# The approvals were logged.
hls access-log --org "$TEAM_ORG"
expect_contains "$out" "approve-device"
hls access-log --org "$first_org"
expect_contains "$out" "deny-device"

e2e_done
