#!/usr/bin/env bash
# Session exports (`helmlock export`, `GET /api/v1/sessions/{id}/export`) in
# html, md and json: secrets redacted, transcript markup never live, and the
# HTML file self-contained (hash-based CSP, nothing remote). Rendering it in
# Chromium with the network blocked is web/e2e/evidence.e2e.ts.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/evidence.sh"
e2e_setup

ev_transcript sess-export-1
hl import
expect_rc 0

no_secrets() { # $1 text, $2 label
    expect_not_contains "$1" "$EV_AWS_KEY"
    expect_not_contains "$1" "$EV_GH_TOKEN"
    [[ "$1" == *"[REDACTED:"* ]] || fail "$2: no redaction marker"
}

# --- JSON ---------------------------------------------------------------
hl export sess-export-1 --format json
expect_rc 0
no_secrets "$out" json
[[ "$(ev_json 'sorted(j)')" == '["events", "exported_at", "generator", "redacted", "session", "version"]' ]] ||
    fail "json export keys: $(ev_json 'sorted(j)')"
[[ "$(ev_json 'j["redacted"]')" == true ]] || fail "json export not marked redacted"
[[ "$(ev_json 'j["session"]["id"]')" == sess-export-1 ]] || fail "json session id"
[[ "$(ev_json 'any("raw_record" in e for e in j["events"])')" == false ]] || fail "redacted json carries raw_record"
# Controls appear in every export format (docs/controls.md).
[[ "$(ev_json '[c for e in j["events"] for r in e.get("risks",[]) for c in r["controls"]]')" == *'SOC2:CC6.1'* ]] ||
    fail "json export has no control references"

# --no-redact: JSON only, owner-only file, carries the raw record.
hl export sess-export-1 --format json --no-redact -o raw.json
expect_rc 0
expect_contains "$out" "NOT redacted"
[[ "$(stat -c %a raw.json 2>/dev/null || stat -f %Lp raw.json)" == 600 ]] || fail "--no-redact file isn't 0600"
grep -q "$EV_AWS_KEY" raw.json || fail "--no-redact json lacks the raw record"
for f in html md; do
    hl export sess-export-1 --format "$f" --no-redact -o "raw.$f"
    expect_rc 2
    [[ ! -e "raw.$f" ]] || fail "--no-redact $f wrote a file"
done

# --- Markdown -------------------------------------------------------------
hl export sess-export-1 --format md
expect_rc 0
md="$out"
no_secrets "$md" md
expect_contains "$md" "SOC2:CC6.1"
# Every line of transcript text sits inside a code fence or code span: the
# hostile markup and the fence breaker never reach Markdown as markup.
MD="$md" python3 -I - <<'PY' || fail "markdown export lets transcript text out of code"
import os, re, sys
fence = None
bad = []
for line in os.environ["MD"].splitlines():
    m = re.match(r"^(`{3,})", line)
    if fence is None and m:
        fence = m.group(1)
        continue
    if fence is not None:
        if line.strip() == fence:
            fence = None
        continue
    # Outside fences: markup may only appear inside code spans.
    outside = re.sub(r"(`+)(?:(?!\1).)*?\1", "", line)
    for needle in ("<script", "<img", "Fence breaker heading", "tracker.example.com"):
        if needle in outside:
            bad.append(line)
if fence is not None:
    bad.append("unterminated fence")
if bad:
    print("\n".join(bad), file=sys.stderr)
    sys.exit(1)
PY

# --- HTML -----------------------------------------------------------------
hl export sess-export-1 -o report.html
expect_rc 0
expect_contains "$out" "redacted"
html="$(cat report.html)"
no_secrets "$html" html
HTML_FILE=report.html python3 -I - <<'PY' || fail "html export isn't self-contained"
import base64, hashlib, os, re, sys
from html.parser import HTMLParser
src = open(os.environ["HTML_FILE"], encoding="utf-8").read()
problems = []
m = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)"', src)
if not m:
    sys.exit("no CSP meta tag")
csp = dict((d.split()[0], d.split()[1:]) for d in m.group(1).split(";") if d.strip())
if csp.get("default-src") != ["'none'"]:
    problems.append(f"default-src is {csp.get('default-src')}")
for d in ("script-src", "style-src"):
    if not csp.get(d) or not all(v.startswith("'sha256-") for v in csp[d]):
        problems.append(f"{d} isn't hash-only: {csp.get(d)}")
if csp.get("img-src", ["data:"]) != ["data:"]:
    problems.append(f"img-src {csp.get('img-src')}")
for d in ("connect-src", "frame-src", "font-src", "media-src"):
    if d in csp:
        problems.append(f"unexpected {d}")

scripts = list(re.finditer(r"<script([^>]*)>(.*?)</script>", src, re.S))
styles = list(re.finditer(r"<style([^>]*)>(.*?)</style>", src, re.S))
outside = re.sub(r"<(script|style)\b.*?</\1>", "", src, flags=re.S)

class P(HTMLParser):
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        for k in ("src", "href", "action", "srcset", "poster", "data"):
            v = a.get(k)
            if v and not v.startswith(("data:", "#")):
                problems.append(f"<{tag} {k}={v}>")
        if tag in ("link", "iframe", "object", "embed", "base", "form", "img"):
            problems.append(f"static <{tag}>")
P().feed(outside)
# Every executable inline script and every style matches a hash the CSP
# allows; the data block is JSON, which the browser never runs.
for m in scripts:
    attrs = m.group(1)
    if "src=" in attrs:
        problems.append(f"external script: {attrs}")
    if 'type="application/json"' in attrs:
        continue
    h = "'sha256-" + base64.b64encode(hashlib.sha256(m.group(2).encode()).digest()).decode() + "'"
    if h not in csp.get("script-src", []):
        problems.append("inline script not allowed by its CSP hash")
for m in styles:
    h = "'sha256-" + base64.b64encode(hashlib.sha256(m.group(2).encode()).digest()).decode() + "'"
    if h not in csp.get("style-src", []):
        problems.append("inline style not allowed by its CSP hash")
# Transcript text only appears escaped inside the data script, never as markup.
for needle in ("__pwned", "tracker.example.com"):
    if needle in outside:
        problems.append(f"{needle} outside the data script")
data = [m.group(2) for m in scripts if 'id="helmlock-data"' in m.group(1)]
if not data or "</" in data[0] or "<script" in data[0]:
    problems.append("the data block doesn't escape '<'")
if problems:
    print("\n".join(problems), file=sys.stderr)
    sys.exit(1)
PY

# --- The API export (always redacted, as a download) -------------------------
ev_start_up
for f in html md json; do
    hdrs="$(curl -s -D - -o "api.$f" -b "$EV_JAR" "$EV_BASE/api/v1/sessions/sess-export-1/export?format=$f")"
    [[ "$hdrs" == *" 200"* ]] || fail "api export $f: ${hdrs:0:200}"
    grep -qi '^content-disposition: attachment' <<<"$hdrs" || fail "api export $f isn't an attachment"
    no_secrets "$(cat "api.$f")" "api $f"
done
ev_get "/api/v1/sessions/sess-export-1/export?format=json"
[[ "$(ev_json 'j["redacted"]')" == true ]] || fail "api json export not redacted"
ev_get "/api/v1/sessions/sess-export-1/export?format=pdf"
[[ "$code" == 400 ]] || fail "unknown export format: HTTP $code"
ev_get "/api/v1/sessions/no-such-session/export?format=json"
expect_code 404 "export of an unknown session"
code="$(curl -s -o /dev/null -w '%{http_code}' "$EV_BASE/api/v1/sessions/sess-export-1/export?format=json")"
expect_code 401 "export without the cookie"

e2e_done
