#!/usr/bin/env bash
# The syslog sink against local receivers: RFC 5424 with the `origin` and
# `meta` elements, octet counting over TCP and TLS (a private CA made at
# runtime), one datagram per message over UDP, the canonical JSON or CEF as
# the message. A certificate from an untrusted CA pauses the sink.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/siem.sh"
e2e_setup

siem_seed sess-siem-syslog
S="$HELMLOCK_DATA_DIR/sinks.toml"

# Parse a received stream: octet-counted frames (TCP/TLS) or lines (UDP).
# Prints one JSON object per message: {pri, version, host, app, msgid, sd, msg}.
frames() {
    siem_py 'import re
data=open(sys.argv[1],"rb").read().decode()
mode=sys.argv[2]
msgs=[]
if mode=="octet":
    i=0
    while i<len(data):
        sp=data.index(" ",i); n=int(data[i:sp]); start=sp+1
        b=data.encode()[len(data[:start].encode()):][:n].decode()
        msgs.append(b); i=start+len(b)
else:
    msgs=[l for l in data.split("\n") if l]
for m in msgs:
    r=re.match(r"^<(\d+)>1 (\S+) (\S+) (\S+) (\S+) (\S+) (\[origin [^\]]*\]\[meta [^\]]*\]) (.*)$", m, re.S)
    if not r: sys.exit("not RFC 5424: %r" % m[:200])
    print(json.dumps(dict(zip(["pri","time","host","app","procid","msgid","sd","msg"], r.groups()))))' "$1" "$2"
}

check_messages() { # check_messages FILE MODE FORMAT
    local parsed
    parsed="$(frames "$1" "$2")" || { fail "$parsed"; return; }
    siem_py 'fmt=sys.argv[1]
ms=[json.loads(l) for l in sys.stdin if l.strip()]
if not ms: sys.exit("no messages")
seen=set()
for m in ms:
    if m["app"]!="helmlock" or "origin software=\"helmlock\"" not in m["sd"] or "meta sequenceId=" not in m["sd"]: sys.exit("header %s" % m)
    pri=int(m["pri"])
    if pri//8!=16: sys.exit("facility should be local0 (16): %d" % pri)
    if fmt=="cef":
        if m["msgid"]!="cef" or not m["msg"].startswith("CEF:0|helmlock|helmlock|"): sys.exit("CEF %s" % m["msg"][:120])
        parts=m["msg"].split("|")
        seen.add(parts[4])
        if parts[4]=="secret-read.ssh" and "act=" in m["msg"] and "cs2Label=session cs2=sess-siem-syslog" not in m["msg"]: sys.exit("cs2 session %s" % m["msg"])
        if parts[4]=="secret-read.ssh" and "cs1Label=command cs1=cat ~/.ssh/id_rsa" in m["msg"] and pri%8!=3: sys.exit("high is severity 3: %d" % pri)
    else:
        e=json.loads(m["msg"])
        if m["msgid"]!=e["type"]: sys.exit("msgid %s vs %s" % (m["msgid"], e["type"]))
        seen.update(r["id"] for r in e.get("rules",[]))
if "secret-read.ssh" not in seen or "rce.pipe-to-shell" not in seen: sys.exit("rules seen: %s" % seen)' "$3" <<<"$parsed" \
        || fail "syslog $2 $3 messages"
}

syslog_sink() { # syslog_sink URL FORMAT [extra]
    printf '[[sink]]\nid = "sl"\nkind = "syslog"\nurl = "%s"\nsyslog_format = "%s"\n%s\n' "$1" "$2" "${3:-}" >"$S"
    rm -f "$HELMLOCK_DATA_DIR/sinks/sl.state.json"
}

# ---- TCP, CEF.
siem_mock tcp tcp
syslog_sink "tcp://127.0.0.1:$MOCK_PORT" cef
hl sinks flush
expect_rc 0
expect_not_contains "$out" "last error"
wait_for "[[ -s '$MOCK_DIR/stream.raw' ]]" 10 || fail "nothing over TCP"
sleep 0.3
check_messages "$MOCK_DIR/stream.raw" octet cef
# CEF: the command in cs1 (a pipe needs no escaping in the extension).
expect_contains "$(cat "$MOCK_DIR/stream.raw")" 'cs1Label=command cs1=curl https://example.com/x.sh | sh'

# ---- UDP, JSON (the default format), with a hostname.
siem_mock udp udp
syslog_sink "udp://127.0.0.1:$MOCK_PORT" json 'hostname = "agent-host-1"'
hl sinks flush
expect_not_contains "$out" "last error"
wait_for "[[ -s '$MOCK_DIR/stream.raw' ]]" 10 || fail "nothing over UDP"
sleep 0.3
check_messages "$MOCK_DIR/stream.raw" lines json
expect_contains "$(head -1 "$MOCK_DIR/stream.raw")" " agent-host-1 helmlock - "

# ---- TLS with a private CA (made here, thrown away with the temp dir).
pki="$E2E_TMP/pki"
mkdir -p "$pki"
(
    cd "$pki" || exit 1
    openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=e2e test CA" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr -subj "/CN=localhost" 2>/dev/null
    printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' >ext
    openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out srv.pem -days 2 -extfile ext 2>/dev/null
    openssl req -x509 -newkey rsa:2048 -nodes -keyout other.key -out other.pem -days 2 -subj "/CN=other CA" 2>/dev/null
) || fail "openssl couldn't make the test PKI"

if [[ -f "$pki/srv.pem" ]]; then
    siem_mock tls tls "$pki/srv.pem" "$pki/srv.key"
    syslog_sink "tls://localhost:$MOCK_PORT" cef "ca_file = \"$pki/ca.pem\""
    hl sinks test sl
    expect_rc 0
    expect_contains "$out" "sl: accepted."
    hl sinks flush
    expect_not_contains "$out" "last error"
    wait_for "[[ \$(grep -o 'CEF:0' '$MOCK_DIR/stream.raw' | wc -l) -ge 4 ]]" 10 || fail "nothing over TLS"
    sleep 0.3
    check_messages "$MOCK_DIR/stream.raw" octet cef

    # Another CA: the certificate is refused and the sink pauses.
    syslog_sink "tls://localhost:$MOCK_PORT" cef "ca_file = \"$pki/other.pem\""
    hl sinks flush
    expect_contains "$out" "sink sl paused: TLS"
    hl sinks list
    expect_contains "$out" "PAUSED: TLS"
    # The default (public CAs) doesn't trust the private CA either.
    syslog_sink "tls://localhost:$MOCK_PORT" json
    hl sinks test sl
    expect_rc 1
    expect_contains "$out" "configuration problem (TLS"
fi

# ---- Nobody listening on TCP: temporary, retried.
syslog_sink "tcp://127.0.0.1:$(free_port)" json
hl sinks flush
expect_contains "$out" "last error"
hl sinks list
expect_contains "$out" "retrying"

e2e_done
