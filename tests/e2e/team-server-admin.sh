#!/usr/bin/env bash
# `helmlock server …` administration against a real Postgres: the master
# key, organizations, users, members, projects, retention, destinations,
# policy and exemptions commands, with their refusals and messages.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/team.sh"
e2e_setup
team_require

# init-key: a private file, never overwritten.
team_key
[[ "$(stat -c %a "$TEAM_KEY")" == 600 ]] || fail "the master key file isn't mode 600"
[[ "$(tr -d '\n' <"$TEAM_KEY" | wc -c)" == 64 ]] || fail "the master key isn't 64 hex digits"
before="$(cat "$TEAM_KEY")"
hl server init-key "$TEAM_KEY"
expect_rc 1
expect_contains "$out" "must not exist yet"
[[ "$(cat "$TEAM_KEY")" == "$before" ]] || fail "init-key overwrote the key"

# The database and the key come from the environment only.
out="$(HELMLOCK_DATABASE_URL='' "$HELMLOCK_BIN" server add-org x --name X 2>&1)"
rc=$?
expect_rc 1
expect_contains "$out" "set HELMLOCK_DATABASE_URL"
out="$(HELMLOCK_DATABASE_URL="$TEAM_PG_URL" "$HELMLOCK_BIN" server add-org x --name X 2>&1)"
rc=$?
expect_rc 1
expect_contains "$out" "HELMLOCK_MASTER_KEY_FILE"
chmod 644 "$TEAM_KEY"
hls access-log --org x
expect_rc 1
expect_contains "$out" "readable by other users"
chmod 600 "$TEAM_KEY"

# Organizations.
hls add-org "Bad-Org" --name "Bad"
expect_rc 1
expect_contains "$out" "invalid organization id"
team_org admin
expect_contains "$out" "created organization $TEAM_ORG"
hls add-org "$TEAM_ORG" --name "Again"
expect_rc 1
expect_contains "$out" "already exists"

# An unknown organization is named as such, never silently empty.
missing="e2e_missing_$TEAM_TAG"
for cmd in "access-log" "list-destinations" "exemptions list" "policy show" "policy key"; do
    # shellcheck disable=SC2086
    hls $cmd --org "$missing"
    expect_rc 1 "$cmd on an unknown org"
    expect_contains "$out" "no organization $missing"
done

# Users: the password comes from stdin, 12+ characters, emails unique.
hls_in "short" add-user --email "$(team_email short)" --name "Short"
expect_rc 1
expect_contains "$out" "at least 12 characters"
expect_not_contains "$out" "short@"
team_user owner owner
hls_in "$TEAM_PW" add-user --email "$(team_email owner)" --name "Again"
expect_rc 1
expect_contains "$out" "already exists"

# Members and roles.
hls add-member --org "$TEAM_ORG" --email "nobody-$TEAM_TAG@example.test"
expect_rc 1
expect_contains "$out" "no user"
hls add-member --org "$missing" --email "$(team_email owner)"
expect_rc 1
expect_contains "$out" "no organization $missing"
team_user dev member
hls add-member --org "$TEAM_ORG" --email "$(team_email dev)" --role admin
expect_rc 0
expect_contains "$out" "is now admin of $TEAM_ORG"

# Projects.
hls add-project --org "$TEAM_ORG" --id web --name Web --git-repo example.test/acme/web
expect_rc 0
expect_contains "$out" "created project web"
hls add-project --org "$TEAM_ORG" --id web --name Web --git-repo example.test/acme/web
expect_rc 1
expect_contains "$out" "already exists"
hls_in "$TEAM_PW" add-user --email "$(team_email outsider)" --name "Outsider"
hls add-project-member --org "$TEAM_ORG" --project web --email "$(team_email outsider)"
expect_rc 1
expect_contains "$out" "is not a member of $TEAM_ORG"
hls add-project-member --org "$TEAM_ORG" --project nope --email "$(team_email dev)"
expect_rc 1
expect_contains "$out" "no project nope"
hls add-project-member --org "$TEAM_ORG" --project web --email "$(team_email dev)"
expect_rc 0
expect_contains "$out" "can now see project web"

# Retention.
hls set-retention --org "$TEAM_ORG" --days 30
expect_contains "$out" "keeps sessions for 30 days"
hls set-retention --org "$TEAM_ORG" --days 0
expect_contains "$out" "keeps sessions forever"
hls apply-retention
expect_rc 0

# Destinations: public https only (unless allowed), URLs never listed.
hls add-destination --org "$TEAM_ORG" --kind webhook --url "http://127.0.0.1:9/hook"
expect_rc 1
expect_contains "$out" "https://"
hls add-destination --org "$TEAM_ORG" --kind webhook --url "https://127.0.0.1:9/hook"
expect_rc 1
hls add-destination --org "$TEAM_ORG" --kind webhook --url "http://127.0.0.1:9/hook-token" --allow-private
expect_rc 0
expect_contains "$out" "signing secret"
dst="$(grep -o 'dst_[A-Za-z0-9_]*' <<<"$out" | head -1)"
hls list-destinations --org "$TEAM_ORG"
expect_contains "$out" "$dst"
expect_contains "$out" "webhook"
expect_not_contains "$out" "hook-token"
hls remove-destination --org "$TEAM_ORG" --id "$dst"
expect_rc 0
hls remove-destination --org "$TEAM_ORG" --id "$dst"
expect_rc 1
expect_contains "$out" "no destination"

# Policy: refused if it doesn't load; versions go up; the key is stable.
hls policy show --org "$TEAM_ORG"
expect_contains "$out" "has no published policy"
printf '[decisions]\n"no.such-rule" = "block"\n' >bad.toml
hls policy push --org "$TEAM_ORG" bad.toml
expect_rc 1
expect_contains "$out" "unknown rule"
printf '[decisions]\n"secret-read.ssh" = "block"\n' >p1.toml
hls policy push --org "$TEAM_ORG" p1.toml
expect_rc 0
expect_contains "$out" "published version 1"
printf '[decisions]\n"secret-read.ssh" = "block"\n"rce.pipe-to-shell" = "warn"\n' |
    HELMLOCK_DATABASE_URL="$TEAM_PG_URL" HELMLOCK_MASTER_KEY_FILE="$TEAM_KEY" \
        "$HELMLOCK_BIN" server policy push --org "$TEAM_ORG" --no-pause - >push.out 2>&1
expect_contains "$(cat push.out)" "published version 2"
expect_contains "$(cat push.out)" "pausing is not allowed"
hls policy show --org "$TEAM_ORG"
expect_contains "$out" "version 2"
expect_contains "$out" "pausing not allowed"
expect_contains "$out" "rce.pipe-to-shell"
hls policy key --org "$TEAM_ORG"
key1="$out"
[[ "$(head -1 <<<"$key1")" =~ ^[0-9a-f]{64}$ ]] || fail "policy key isn't 64 hex digits: $key1"
expect_contains "$key1" "fingerprint "
hls policy key --org "$TEAM_ORG"
[[ "$out" == "$key1" ]] || fail "the policy key changed between calls"

# Exemptions: nothing pending; unknown ids are refused.
hls exemptions list --org "$TEAM_ORG"
expect_rc 0
[[ -z "$out" ]] || fail "expected no exemption requests: $out"
hls exemptions grant --org "$TEAM_ORG" exm_nope
expect_rc 1
expect_contains "$out" "no pending exemption request"

# Another master key can't read this organization's keys.
other="$E2E_TMP/other.key"
"$HELMLOCK_BIN" server init-key "$other" >/dev/null
out="$(HELMLOCK_DATABASE_URL="$TEAM_PG_URL" HELMLOCK_MASTER_KEY_FILE="$other" \
    "$HELMLOCK_BIN" server policy key --org "$TEAM_ORG" 2>&1)"
rc=$?
expect_rc 1 "a different master key"
expect_not_contains "$out" "$(head -1 <<<"$key1")"

# run: refuses a public URL that isn't http(s).
hls run --listen 127.0.0.1:1 --public-url ftp://example.test
expect_rc 1
expect_contains "$out" "--public-url must start with https://"

e2e_done
