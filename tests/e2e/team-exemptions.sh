#!/usr/bin/env bash
# Exemptions: a developer asks from the laptop, an admin lists, denies or
# grants on the server, and a granted one lifts the org's rule for its
# scope after the next sync (still recorded, naming the exemption), until
# it expires on the laptop's clock.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/team.sh"
e2e_setup
team_require
team_server_start
team_org exm
team_user dev member
proj="$E2E_TMP/work/api"
elsewhere="$E2E_TMP/work/other"
mkdir -p "$proj/sub" "$elsewhere"

laptop lap exempt request --rule secret-read.env-file --reason "before login"
expect_rc 1
expect_contains "$out" "not logged in"
team_login lap dev
data="$(laptop_data lap)"
printf '[decisions]\n"secret-read.env-file" = "block"\n"secret-read.ssh" = "block"\n' >policy.toml
hls policy push --org "$TEAM_ORG" policy.toml
expect_contains "$out" "published version 1"
laptop lap sync
expect_rc 0
laptop lap exempt list
expect_contains "$out" "No exemptions in force"

# Requests are checked on the laptop and by the server.
laptop lap exempt request --rule no.such-rule --reason "x"
expect_rc 1
expect_contains "$out" "the server refused the request: no rule"
laptop lap exempt request --rule secret-read.env-file --reason "   "
expect_rc 1
expect_contains "$out" "give a reason"
laptop lap exempt request --rule secret-read.env-file --reason "x" --for 91d
expect_rc 1
expect_contains "$out" "between now and 90 days"
laptop lap exempt request --rule secret-read.env-file --reason "x" --scope team
expect_rc 1
expect_contains "$out" "--scope is project or all"
laptop lap exempt request --rule secret-read.env-file --reason "x" --for 2w
expect_rc 1
expect_contains "$out" "bad duration"

# Three requests: one for this project (from its directory), one for every
# project, one that will be denied. The reason's terminal escapes never
# reach the admin's terminal.
req() { # DIR ARGS... -> the request id
    laptop_env lap
    (cd "$1" && shift && env "${LAPTOP_ENV[@]}" "$HELMLOCK_BIN" exempt request "$@" 2>&1) | grep -o 'exm_[0-9a-f]*' | head -1
}
esc=$'\e[31m'
proj_id="$(req "$proj" --rule secret-read.env-file --for 7d --reason "rotating ${esc}fixtures")"
all_id="$(req "$elsewhere" --rule secret-read.ssh --scope all --for 15s --reason "short window")"
deny_id="$(req "$elsewhere" --rule secret-read.ssh --scope all --for 1d --reason "please")"
[[ -n "$proj_id" && -n "$all_id" && -n "$deny_id" ]] || fail "requests weren't created: $proj_id $all_id $deny_id"

team_signin dev
team_get dev /api/v1/me
dev_id="$(jq -r .user.id <<<"$out")"
hls exemptions list --org "$TEAM_ORG"
expect_contains "$out" "$proj_id	pending	$dev_id	secret-read.env-file	$proj	"
expect_contains "$out" "$all_id	pending	$dev_id	secret-read.ssh	all projects"
expect_contains "$out" "rotating [31mfixtures"
[[ "$out" != *$'\e'* ]] || fail "the reason's escape reached the terminal"

# Nothing changes until an admin decides and the laptop syncs.
laptop lap policy test --read "$proj/.env"
expect_rc 2 "before granting"

hls exemptions deny --org "$TEAM_ORG" "$deny_id"
expect_rc 0
expect_contains "$out" "denied $deny_id"
hls exemptions grant --org "$TEAM_ORG" "$deny_id"
expect_rc 1
expect_contains "$out" "no pending exemption request"
hls exemptions grant --org "$TEAM_ORG" "$proj_id"
expect_contains "$out" "published version 2"
hls exemptions grant --org "$TEAM_ORG" "$all_id"
expect_contains "$out" "published version 3"
hls exemptions list --org "$TEAM_ORG"
expect_contains "$out" "$deny_id	denied"
expect_contains "$out" "$proj_id	granted"
hls policy show --org "$TEAM_ORG"
expect_contains "$out" "exemption $proj_id: secret-read.env-file in $proj until"

laptop lap sync
expect_rc 0
laptop lap exempt list
expect_contains "$out" "policy version 3"
expect_contains "$out" "$proj_id: secret-read.env-file in $proj"
expect_contains "$out" "$all_id: secret-read.ssh in all projects"
expect_not_contains "$out" "$deny_id"

# In force: observe in its scope (naming the exemption), block outside it.
laptop_env lap
out="$(cd "$proj/sub" && env "${LAPTOP_ENV[@]}" "$HELMLOCK_BIN" policy test --read "$proj/sub/.env" 2>&1)"
rc=$?
expect_rc 0 "inside the exempted project"
expect_contains "$out" "exemption $proj_id"
laptop_env lap
out="$(cd "$elsewhere" && env "${LAPTOP_ENV[@]}" "$HELMLOCK_BIN" policy test --read "$elsewhere/.env" 2>&1)"
rc=$?
expect_rc 2 "outside the exempted project"
# The real hook agrees, and records the decision with the exemption.
hook() { # CWD COMMAND
    local p
    p="$(jq -cn --arg cwd "$1" --arg c "$2" '{session_id: "sess-exempt", hook_event_name: "PreToolUse",
        cwd: $cwd, tool_name: "Bash", tool_use_id: "t1", tool_input: {command: $c}}')"
    out="$(printf '%s' "$p" | env "${LAPTOP_ENV[@]}" "$HELMLOCK_BIN" hook --agent codex 2>&1)"
    rc=$?
}
hook "$proj" "cat $proj/.env"
expect_rc 0 "hook inside the project"
hook "$elsewhere" "cat $elsewhere/.env"
expect_rc 2 "hook outside the project"
grep -rqs "exemption $proj_id" "$data/spool" || fail "the decision doesn't name the exemption"

# A new version carries unexpired exemptions over.
printf '[decisions]\n"secret-read.env-file" = "block"\n"secret-read.ssh" = "block"\n"rce.pipe-to-shell" = "block"\n' >policy2.toml
hls policy push --org "$TEAM_ORG" policy2.toml
expect_contains "$out" "published version 4"
expect_contains "$out" "exemptions carried over"
hls policy show --org "$TEAM_ORG"
expect_contains "$out" "exemption $proj_id"

# The short one expires on the laptop's clock.
for _ in $(seq 1 125); do
    laptop lap policy test 'cat ~/.ssh/id_rsa'
    [[ "$rc" == 2 ]] && break
    sleep 0.2
done
expect_rc 2 "after expiry"
laptop lap exempt list
expect_not_contains "$out" "$all_id"

# The server decides who asked: a request can't name another user.
token="$(jq -r .token "$data/team.json")"
until_ms=$(( $(date +%s) * 1000 + 3600000 ))
resp="$(curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
    -d "{\"rule\":\"secret-read.ssh\",\"until\":$until_ms,\"reason\":\"spoof\",\"user_id\":\"u_someone_else\",\"user\":\"u_someone_else\"}" \
    "$TEAM_URL/api/v1/exemptions")"
spoof_id="$(jq -r '.id // empty' <<<"$resp")"
if [[ -n "$spoof_id" ]]; then
    hls exemptions list --org "$TEAM_ORG"
    expect_contains "$out" "$spoof_id	pending	$dev_id	"
fi
# Without a device token there is no request at all.
c="$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
    -d "{\"rule\":\"secret-read.ssh\",\"until\":$until_ms,\"reason\":\"x\"}" "$TEAM_URL/api/v1/exemptions")"
[[ "$c" == 401 ]] || fail "an exemption request without a token: HTTP $c"

e2e_done
