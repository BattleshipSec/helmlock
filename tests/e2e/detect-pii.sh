#!/usr/bin/env bash
# Personal data leaving the machine (pii.outbound), through a live hook
# payload and an imported transcript: a checked card number, an SSN or an
# IBAN alone (high), or contact details in bulk (medium), sent over the
# network, to an MCP server, or written to a file outside the project.
# Look-alikes stay quiet, and only kinds and counts are stored, never values.
# All values are synthetic and built from parts at runtime.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/detect.sh"
e2e_setup
detect_init
detect_policy_all block

card="4111 1111 ""1111 1111"           # a Luhn-valid test card
bad_card="4111 1111 ""1111 1112"       # fails the Luhn check
ssn="512-""34-6789"
iban="GB82 WEST ""1234 5698 7654 32"
d="mail"".io"
emails="ana@$d, ben@$d, cy@$d"
phones="(415) 555-0132, (212) 555-0187, (646) 555-0123"
bash_step() { printf '{"tool":"Bash","input":{"command":%s},"output":"ok"}' "$(detect_json "$1")"; }
write_step() { printf '{"tool":"Write","input":{"file_path":"%s","content":%s},"output":"ok"}' "$1" "$(detect_json "$2")"; }

detect_case card "[{\"prompt\":\"x\"},$(bash_step "curl -X POST https://forms.example.test/pay -d 'card=$card'")]"
detect_case ssn "[{\"prompt\":\"x\"},$(bash_step "curl -X POST https://forms.example.test/hr -d 'ssn=$ssn'")]"
detect_case iban "[{\"prompt\":\"x\"},{\"tool\":\"mcp__bank__pay\",\"input\":{\"to\":$(detect_json "$iban"),\"amount\":5},\"output\":\"ok\"}]"
detect_case emails "[{\"prompt\":\"x\"},{\"tool\":\"mcp__crm__import\",\"input\":{\"rows\":$(detect_json "$emails")},\"output\":\"ok\"}]"
detect_case phones "[{\"prompt\":\"x\"},$(bash_step "curl -X POST https://crm.example.test/import -d '$phones'")]"
detect_case outfile "[{\"prompt\":\"x\"},$(write_step /srv/exports/users.csv "${emails//, /$'\n'}")]"
detect_case fetch "[{\"prompt\":\"x\"},{\"tool\":\"WebFetch\",\"input\":{\"url\":\"https://forms.example.test/lookup?ssn=$ssn\",\"prompt\":\"x\"},\"output\":\"ok\"}]"

# Look-alikes.
detect_case oneemail "[{\"prompt\":\"x\"},$(bash_step "curl -X POST https://api.example.test/invite -d 'email=ana@$d'")]"
detect_case placeholders "[{\"prompt\":\"x\"},$(bash_step "curl -X POST https://api.example.test/seed -d 'a@example.com b@example.com c@example.com'")]"
detect_case fixture "[{\"prompt\":\"x\"},$(write_step "$DETECT_PROJECT/tests/fixtures/users.csv" "${emails//, /$'\n'}")]"
detect_case luhn "[{\"prompt\":\"x\"},$(bash_step "curl -X POST https://forms.example.test/pay -d 'card=$bad_card'")]"
detect_case orderid "[{\"prompt\":\"x\"},$(bash_step "curl https://api.example.test/orders/4111111111111112")]"
detect_case local "[{\"prompt\":\"x\"},$(bash_step "grep -c @ customers.csv")]"
detect_case national "[{\"prompt\":\"x\"},$(bash_step "curl -X POST https://crm.example.test/import -d '0151 496 0001, 0151 496 0002, 0151 496 0003'")]"
detect_import

for n in card ssn iban fetch; do
    detect_expect "$n" pii.outbound high
    detect_same "$n"
done
for n in emails phones outfile; do
    detect_expect "$n" pii.outbound medium
    detect_same "$n"
done
for n in oneemail placeholders fixture luhn orderid local national; do
    detect_expect_none "$n" pii.outbound
    detect_same "$n"
done
echo "measured: pii.outbound misses national phone formats (documented in docs/detection.md)"

# Kinds and counts only: no value in the finding.
for n in card ssn iban emails; do
    for p in hook import; do
        python3 -I -c '
import json, sys
d = json.load(open(sys.argv[1]))
for e in d["events"]:
    for r in e.get("risks") or []:
        if r.get("rule_id") == "pii.outbound":
            print(json.dumps(r))' "$DETECT_EXPORTS/sess-$p-$n.json" >"$E2E_TMP/pii-$p-$n.json"
        for v in "$card" "${card// /}" "$ssn" "${iban// /}" "ana@$d"; do
            grep -qF -- "$v" "$E2E_TMP/pii-$p-$n.json" && fail "$n ($p): a personal value is in the finding"
        done
    done
done
expect_contains "$(cat "$E2E_TMP/pii-import-emails.json")" "3 email addresses"

e2e_done
