#!/usr/bin/env python3
"""Mock SIEM receivers for the siem end-to-end tests (python3 stdlib only).

    siem_mock.py http PORT DIR             # HTTP collector (every HTTP sink kind)
    siem_mock.py tcp PORT DIR              # plain TCP syslog
    siem_mock.py tls PORT DIR CERT KEY     # syslog over TLS
    siem_mock.py udp PORT DIR              # UDP syslog

HTTP: every request except /__* is appended to DIR/requests.ndjson as
{"method", "path", "headers", "body"} (body as text, or "body_b64" when it
isn't UTF-8). How it answers is set at runtime:

    POST /__rules  [{"action": "status", "code": 503, "times": 1,
                     "path": "/x", "body": "needle", "retry_after": 2}, ...]

Rules are checked in order; the first whose `path` and `body` substrings
match (both optional) and that has `times` left (default: forever) applies:
- status: answer `code` (with Retry-After when given);
- sleep: wait `seconds`, then answer 200 (a timeout for the client);
- drop: close the connection without answering;
- elastic_item: answer a `_bulk` 200 with per-item results: `items` maps a
  substring to a status, given to every document containing it (others 201).
Without a matching rule the answer is 200 (a `_bulk` gets a per-item 201,
a `.../token` path an Entra-style token).

TCP/TLS/UDP: everything received is appended to DIR/stream.raw (UDP: one
datagram per line). Synthetic test data only.
"""

import base64
import json
import os
import socket
import socketserver
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOCK = threading.Lock()
RULES = []


def record(path, obj):
    with LOCK, open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj) + "\n")


def pick(path, body):
    with LOCK:
        for r in RULES:
            if r.get("times", 1) <= 0 and "times" in r:
                continue
            if r.get("path") and r["path"] not in path:
                continue
            if r.get("body") and r["body"] not in body:
                continue
            if "times" in r:
                r["times"] -= 1
            return dict(r)
    return None


def bulk_items(body, rule):
    lines = [l for l in body.split("\n") if l.strip()]
    items = []
    errors = False
    for i in range(0, len(lines) - 1, 2):
        head = json.loads(lines[i]).get("create", {})
        doc = lines[i + 1]
        code = 201
        for needle, c in (rule or {}).get("items", {}).items():
            if needle in doc:
                code = int(c)
                break
        item = {"_index": head.get("_index"), "_id": head.get("_id"), "status": code}
        if code >= 300 and code != 409:
            errors = True
            item["error"] = {"type": "mapper_parsing_exception", "reason": "synthetic"}
        elif code == 409:
            errors = True
            item["error"] = {"type": "version_conflict_engine_exception"}
        items.append({"create": item})
    return {"took": 1, "errors": errors, "items": items}


def http_main(port, out):
    log = os.path.join(out, "requests.ndjson")

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def reply(self, code, body=b"", headers=None):
            self.send_response(code)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def handle_any(self):
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if n else b""
            if self.path == "/__rules":
                global RULES
                with LOCK:
                    RULES = json.loads(raw or b"[]")
                return self.reply(200, b"ok")
            entry = {
                "method": self.command,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
            }
            try:
                text = raw.decode("utf-8")
                entry["body"] = text
            except UnicodeDecodeError:
                text = ""
                entry["body_b64"] = base64.b64encode(raw).decode()
            record(log, entry)
            rule = pick(self.path, text)
            action = rule.get("action") if rule else None
            if action == "drop":
                self.close_connection = True
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                return
            if action == "sleep":
                time.sleep(float(rule.get("seconds", 15)))
            if action == "status":
                h = {"Content-Type": "application/json"}
                if rule.get("retry_after") is not None:
                    h["Retry-After"] = str(rule["retry_after"])
                return self.reply(int(rule["code"]), b'{"error":"synthetic"}', h)
            if self.path.endswith("/_bulk"):
                body = json.dumps(bulk_items(text, rule if action == "elastic_item" else None))
                return self.reply(200, body.encode(), {"Content-Type": "application/json"})
            if self.path.endswith("/token"):
                tok = {"access_" + "token": "tok-" + "synthetic", "expires_in": 3600}
                return self.reply(200, json.dumps(tok).encode(), {"Content-Type": "application/json"})
            self.reply(200, b'{"text":"Success","code":0}', {"Content-Type": "application/json"})

        do_POST = handle_any
        do_PUT = handle_any
        do_GET = handle_any
        do_HEAD = handle_any

    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()


def stream_main(port, out, wrap=None):
    raw = os.path.join(out, "stream.raw")

    class S(socketserver.BaseRequestHandler):
        def handle(self):
            conn = self.request
            if wrap:
                try:
                    conn = wrap.wrap_socket(conn, server_side=True)
                except (ssl.SSLError, OSError) as e:
                    record(os.path.join(out, "tls-errors.ndjson"), {"error": str(e)})
                    return
            while True:
                try:
                    data = conn.recv(65536)
                except (ssl.SSLError, OSError):
                    break
                if not data:
                    break
                with LOCK, open(raw, "ab") as f:
                    f.write(data)

    class T(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    T(("127.0.0.1", port), S).serve_forever()


def udp_main(port, out):
    raw = os.path.join(out, "stream.raw")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    while True:
        data, _ = s.recvfrom(65535)
        with open(raw, "ab") as f:
            f.write(data + b"\n")


def main():
    kind, port, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    os.makedirs(out, exist_ok=True)
    open(os.path.join(out, "ready"), "w").close() if kind == "udp" else None
    if kind == "http":
        http_main(port, out)
    elif kind == "tcp":
        stream_main(port, out)
    elif kind == "tls":
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(sys.argv[4], sys.argv[5])
        stream_main(port, out, ctx)
    elif kind == "udp":
        udp_main(port, out)
    else:
        sys.exit("unknown kind " + kind)


if __name__ == "__main__":
    main()
