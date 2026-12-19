#!/usr/bin/env bash
# The doc-command check, end to end.
#
# Part 1, scripts/check-doc-commands.sh: every `helmlock ...` example in
# README.md and docs/*.md parses (and the safe ones run). Then the checker
# itself is checked on a throwaway doc tree: it must catch an unknown
# command, an unknown flag, a safe example that fails, and a shell
# construct, and must not run anything outside its sandbox.
#
# Part 2, the SIEM docs run as written. docs/siem.md's configuration
# examples are taken from the page itself (every fenced toml block):
#   1. verbatim, they load (`sinks list` shows every documented id and kind);
#   2. pointed at local mock receivers (only url/endpoint/path/ca_file
#      change, plus allow_private and Sentinel's token_url), the page's bash
#      block runs line by line, as written, and every sink delivers to the
#      documented path with the documented credentials header;
#   3. the settings table holds: every `events` and `min_severity` value,
#      `allow_private` off by default (http:// and private addresses refused
#      for every URL-bearing kind), and a paused sink is explained by both
#      `sinks list` and `helmlock doctor`;
#   4. the page's links resolve, and docs/cli.md's `sinks` row matches the
#      binary.
# Synthetic data only.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/siem.sh"
e2e_setup

# ---- Part 1: scripts/check-doc-commands.sh.
script="$E2E_ROOT/scripts/check-doc-commands.sh"
out="$(bash "$script" "$HELMLOCK_BIN" 2>&1)"
rc=$?
expect_rc 0
expect_contains "$out" "0 failed"
checked="$(sed -nE 's/.* ([0-9]+) examples checked.*/\1/p' <<<"$out")"
((${checked:-0} >= 50)) || fail "only ${checked:-0} examples found: is the extraction broken?"

# A fake repository with deliberate mistakes.
fake="$E2E_TMP/repo"
mkdir -p "$fake/scripts" "$fake/docs"
cp "$script" "$fake/scripts/"
cat >"$fake/README.md" <<'MD'
# fake

```bash
helmlock policy test 'cat ~/.ssh/id_rsa'
helmlock sinks list
```
MD
marker="$E2E_TMP/should-not-exist"
cat >"$fake/docs/broken.md" <<MD
# broken

\`\`\`bash
helmlock no-such-command
helmlock sinks list --no-such-flag
helmlock policy preset no-such-preset
helmlock policy test 'ls' ; touch $marker
helmlock search "\$(touch $marker)"
\`\`\`
MD
out="$(bash "$fake/scripts/check-doc-commands.sh" "$HELMLOCK_BIN" 2>&1)"
rc=$?
expect_rc 1
expect_contains "$out" "docs/broken.md:4: unknown command"
expect_contains "$out" "docs/broken.md:5: unknown option(s) --no-such-flag"
expect_contains "$out" "docs/broken.md:6: exit"
expect_contains "$out" "docs/broken.md:7: not a simple command"
expect_contains "$out" "docs/broken.md:8: not a simple command"
expect_contains "$out" "5 failed"
expect_not_contains "$out" "README.md"
[[ ! -e "$marker" ]] || fail "the checker ran a shell construct from a doc"

# It never touches the caller's HOME or data directory.
[[ ! -e "$HELMLOCK_DATA_DIR/rules.toml" ]] || fail "the checker wrote to the caller's data directory"

# ---- Part 2: docs/siem.md, run as written.
DOC="$E2E_ROOT/docs/siem.md"
CONF="$HELMLOCK_DATA_DIR/sinks.toml"
mkdir -p "$HELMLOCK_DATA_DIR"

# Fenced blocks of a language, NUL-separated.
blocks() {
    siem_py 'import re
text=open(sys.argv[1], encoding="utf-8").read()
for lang, body in re.findall(r"^```(\w*)\n(.*?)^```", text, re.S | re.M):
    if lang == sys.argv[2]: sys.stdout.write(body + "\0")' "$DOC" "$1"
}
doc_toml="$(blocks toml | tr '\0' '\n')"
[[ -n "$doc_toml" ]] || fail "no toml blocks in docs/siem.md"
ids="$(siem_py 'import re
for m in re.finditer(r"^id = \"([^\"]+)\"\nkind = \"([^\"]+)\"", sys.stdin.read(), re.M): print(m.group(1), m.group(2))' <<<"$doc_toml")"
((${#ids} > 0)) || fail "no sinks in the documented examples"
echo "documented sinks: $(tr '\n' ' ' <<<"$ids")"

# ---- 1. Verbatim. Loading checks that URLs are public, which resolves the
# documented hosts; without DNS (an offline box) the hosts become a public
# IP literal and everything else stays as written.
printf '%s\n' "$doc_toml" >"$CONF"
hl sinks list
if [[ "$out" == *"can't resolve the host"* || "$out" == *"doesn't resolve"* ]]; then
    echo "note: no DNS here; the documented hosts are checked as a public IP literal"
    sed -E 's#^(url|endpoint) = "https://[^/:"]+#\1 = "https://1.1.1.1#' <<<"$doc_toml" >"$CONF"
    hl sinks list
fi
expect_rc 0 "the documented sinks.toml doesn't load"
while read -r id kind; do
    expect_contains "$out" "$id  $kind  "
done <<<"$ids"

# ---- 2. Against mock receivers.
siem_mock http col
HP="$MOCK_PORT"
HD="$MOCK_DIR"
siem_mock tcp syslog
SP="$MOCK_PORT"
SD="$MOCK_DIR"
siem_py 'import re
text, hp, sp, out = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
def http(m): return "%s = \"http://127.0.0.1:%s%s\"" % (m.group(1), hp, m.group(3) or "")
text = re.sub(r"^(url|endpoint) = \"https://([^/\"]+)(/[^\"]*)?\"", http, text, flags=re.M)
text = re.sub(r"^url = \"tls://[^\"]+\"", "url = \"tcp://127.0.0.1:%s\"" % sp, text, flags=re.M)
text = re.sub(r"^ca_file = .*\n", "", text, flags=re.M)
text = re.sub(r"^path = \"[^\"]+\"", "path = \"%s\"" % out, text, flags=re.M)
# Every sink: local destinations allowed; Sentinel: a local token endpoint.
text = re.sub(r"^(\[\[sink\]\])$", r"\1\nallow_private = true", text, flags=re.M)
text = re.sub(r"^(kind = \"sentinel\")$", lambda m: m.group(1) + "\ntoken_url = \"http://127.0.0.1:%s/oauth/token\"" % hp, text, flags=re.M)
print(text)' "$doc_toml" "$HP" "$SP" "$E2E_TMP/out/events.ndjson" >"$CONF"
# Every *_env the page names gets a synthetic value.
while read -r var; do
    export "$var=synthetic-${var,,}"
done < <(grep -oE '_env = "[A-Z0-9_]+"' <<<"$doc_toml" | cut -d'"' -f2 | sort -u)
export HELMLOCK_WEBHOOK_SECRET="whsec""_$(printf 'synthetic-doc-key' | base64)"

siem_seed sess-siem-docs
# The page's bash block, line by line, as written.
ran=0
while IFS= read -r line; do
    line="$(sed -E 's/[[:space:]]{2,}#.*$//; s/[[:space:]]+$//' <<<"$line")"
    [[ "$line" =~ ^helmlock[[:space:]] ]] || continue
    read -ra words <<<"$line"
    hl "${words[@]:1}"
    ran=$((ran + 1))
    echo "  \$ $line -> exit $rc"
    expect_rc 0 "$line"
    case "${words[1]} ${words[2]:-}" in
        "sinks test")
            expect_contains "$out" "${words[3]}: accepted."
            ;;
        "sinks list")
            while read -r id kind; do
                expect_contains "$out" "$id  $kind  "
            done <<<"$ids"
            ;;
        "sinks flush")
            while read -r id kind; do
                [[ "$out" =~ $id:\ sent\ [1-9] ]] || fail "documented sink $id sent nothing: ${out:0:600}"
            done <<<"$ids"
            expect_not_contains "$out" "last error"
            ;;
    esac
done < <(blocks bash | tr '\0' '\n')
((ran >= 3)) || fail "ran only $ran documented commands"

# Each documented destination got the documented path and credentials.
siem_py 'from urllib.parse import unquote
rs=[json.loads(l) for l in open(sys.argv[1])]
env=os.environ
def at(p): return [r for r in rs if unquote(r["path"]).startswith(p)]
want={
 "/ingest": ("authorization", "Bearer " + env["HELMLOCK_COLLECTOR_TOKEN"]),
 "/v1/logs": None,
 "/helmlock": ("webhook-signature", "v1,"),
 "/services/collector/event": ("authorization", "Splunk " + env["HELMLOCK_SPLUNK_TOKEN"]),
 "/_bulk": ("authorization", "ApiKey " + env["HELMLOCK_ELASTIC_API_KEY"]),
 "/api/v2/logs": ("dd-api-key", env["DD_API_KEY"]),
 "/dataCollectionRules/dcr-0123456789abcdef0123456789abcdef/streams/Custom-HelmlockEvents": ("authorization", "Bearer "),
 "/acme-security-archive/agents/helmlock/": ("authorization", "AWS4-HMAC-SHA256 Credential=" + env["HELMLOCK_S3_KEY"] + "/"),
}
bad=[]
for p, h in want.items():
    got=at(p)
    if not got: bad.append("nothing at " + p); continue
    if h and not all(r["headers"].get(h[0], "").startswith(h[1]) for r in got):
        bad.append("%s: header %s isn'\''t %s..." % (p, h[0], h[1]))
tok=at("/oauth/token")
if not tok or "client_id=%3Capp+registration+id%3E" not in tok[0]["body"] and "client_id=<app" not in unquote(tok[0]["body"]):
    bad.append("sentinel token request: %s" % (tok[:1],))
if bad: sys.exit("; ".join(bad))' "$HD/requests.ndjson" || fail "documented destinations"
# Splunk: the documented index; Elastic: the documented data streams.
siem_py 'rs=[json.loads(l) for l in open(sys.argv[1])]
sp=[json.loads(x) for r in rs if r["path"].startswith("/services/collector/event") for x in r["body"].replace("}{", "}\n{").splitlines() if x.strip()]
if not sp or any(e.get("index")!="security" for e in sp): sys.exit("splunk index")
es=[json.loads(x) for r in rs if r["path"].endswith("/_bulk") for x in r["body"].splitlines()[::2]]
idx={e["create"]["_index"] for e in es}
if not idx or not idx <= {"logs-helmlock.action-default","logs-helmlock.finding-default","logs-helmlock.audit-default"}: sys.exit("elastic indices %s" % idx)
dd=[x for r in rs if r["path"].startswith("/api/v2/logs") for x in json.loads(r["body"])]
if not dd or any(x.get("service")!="helmlock" or x.get("ddsource")!="helmlock" for x in dd): sys.exit("datadog service")' "$HD/requests.ndjson" \
    || fail "documented per-destination settings"
[[ -s "$E2E_TMP/out/events.ndjson" ]] || fail "the ocsf_file sink wrote nothing"
wait_for "grep -q 'CEF:0' '$SD/stream.raw'" 5 || fail "syslog_format = \"cef\" didn't send CEF"

# ---- 3. The settings table.
one() { # one sink of a kind, with extra lines; `sinks list` result in $out
    printf '[[sink]]\nid = "s"\n%s\n' "$1" >"$CONF"
    hl sinks list
}
for ev in finding decision approval integrity action; do
    one "kind = \"ocsf_file\"
path = \"$E2E_TMP/x.ndjson\"
events = [\"$ev\"]"
    expect_rc 0 "events = [$ev]"
done
one "kind = \"ocsf_file\"
path = \"$E2E_TMP/x.ndjson\"
events = [\"everything\"]"
[[ "$rc" != 0 ]] || fail "an unknown event type was accepted"
for sev in info low medium high critical; do
    one "kind = \"ocsf_file\"
path = \"$E2E_TMP/x.ndjson\"
min_severity = \"$sev\"
max_backlog = 1000
max_age_days = 1"
    expect_rc 0 "min_severity = $sev"
done
one "kind = \"ocsf_file\"
path = \"$E2E_TMP/x.ndjson\"
min_severity = \"urgent\""
[[ "$rc" != 0 ]] || fail "an unknown min_severity was accepted"
one "kind = \"ocsf_http\"
url = \"https://collector.example.com/ingest\"
token = \"literal-secret\""
[[ "$rc" != 0 ]] || fail "a secret written in sinks.toml was accepted (only *_env names are)"

# allow_private is off by default: plain http and local addresses are
# refused for every kind that sends to a URL ("URLs must be public https://").
url_kinds=(
    'kind = "ocsf_http"|url = "%s"'
    'kind = "otlp"|url = "%s"'
    'kind = "webhook"|url = "%s"'
    'kind = "splunk_hec"|url = "%s"'
    'kind = "elastic"|url = "%s"'
    'kind = "datadog"|url = "%s"'
    'kind = "sentinel"|url = "%s"|dcr_id = "dcr-1"|client_id = "c"|tenant_id = "t"|client_secret_env = "X"'
    'kind = "sentinel"|url = "https://1.1.1.1"|token_url = "%s"|dcr_id = "dcr-1"|client_id = "c"|client_secret_env = "X"'
    'kind = "s3"|endpoint = "%s"|bucket = "b"|access_key_env = "K"|secret_key_env = "S"'
)
for k in "${url_kinds[@]}"; do
    for u in "http://1.1.1.1/x" "https://127.0.0.1:9/x" "https://10.0.0.5/x"; do
        # shellcheck disable=SC2059
        one "$(printf "${k//|/\\n}" "$u")"
        [[ "$rc" != 0 ]] || fail "accepted without allow_private: ${k%%|*} $u"
        one "$(printf "${k//|/\\n}" "$u")
allow_private = true"
        expect_rc 0 "${k%%|*} $u with allow_private"
    done
done

# A paused sink: `sinks list` and `doctor` both say why.
siem_rules "$HP" '[{"action": "status", "code": 401, "path": "/denied"}]'
printf '[[sink]]\nid = "denied"\nkind = "ocsf_http"\nurl = "http://127.0.0.1:%s/denied"\nallow_private = true\nmin_severity = "info"\n' "$HP" >"$CONF"
hl sinks flush
hl sinks list
expect_contains "$out" "denied  ocsf_http"
expect_contains "$out" "PAUSED"
expect_contains "$out" "401"
hl doctor
expect_contains "$out" "denied"
expect_contains "$out" "401"

# ---- 4. Links and the command reference.
siem_py 'import re
root=os.path.dirname(sys.argv[1]); bad=[]
for target in re.findall(r"\]\((\.\./[^)#]+|[a-z][^):#]*\.md)\)", open(sys.argv[1]).read()):
    if not os.path.exists(os.path.normpath(os.path.join(root, target))): bad.append(target)
if bad: sys.exit("broken links: %s" % bad)' "$DOC" || fail "docs/siem.md links"
siem_py 'json.load(open(sys.argv[1]))' "$E2E_ROOT/content/sentinel/helmlock-dcr.json" || fail "the Sentinel template isn't JSON"
hl sinks --help
for c in list test flush; do expect_contains "$out" "  $c"; done
expect_contains "$(cat "$E2E_ROOT/docs/cli.md")" '`sinks list\|test ID\|flush`'

e2e_done
