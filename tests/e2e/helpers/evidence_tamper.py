"""Tamper with a helmlock evidence bundle, then (optionally) re-sign it with a
fresh Ed25519 key so that every hash and signature in it is consistent again.

This is the attack docs/evidence-format.md says a self-attested check can't
catch: whoever holds a key can rewrite a bundle and sign it. Verifiers must
reject it with an expected key, and say "self-attested" without one.

    python3 -I evidence_tamper.py IN OUT [edits...] [--resign KEYDIR [--manifest-only]]

Edits: --edit-event-text TEXT (first event's text), --edit-finding TEXT (first
finding's explanation), --edit-receipt (flip the first receipt's decision),
--truncate N (drop the last N ledger rows).

Python stdlib only; Ed25519 comes from the openssl command line.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys


def canon(v):
    # RFC 8785 for what bundles contain: ASCII keys and integers only.
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


class Key:
    def __init__(self, keydir):
        os.makedirs(keydir, exist_ok=True)
        self.pem = os.path.join(keydir, "attacker.pem")
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "ed25519", "-out", self.pem],
            check=True,
            capture_output=True,
        )
        der = subprocess.run(
            ["openssl", "pkey", "-in", self.pem, "-pubout", "-outform", "DER"],
            check=True,
            capture_output=True,
        ).stdout
        self.public = der[-32:].hex()
        self.key_id = hashlib.sha256(der[-32:]).hexdigest()[:16]
        self.msg = os.path.join(keydir, "msg")

    def sign(self, text):
        with open(self.msg, "wb") as f:
            f.write(text.encode("utf-8"))
        return subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", self.pem, "-rawin", "-in", self.msg],
            check=True,
            capture_output=True,
        ).stdout.hex()


def resign_manifest(b, key):
    m = b["manifest"]
    m["device_key"] = key.public
    b.setdefault("public_keys", {})["device"] = key.public
    for name in m["sections"]:
        m["sections"][name] = sha(canon(b[name]))
    b["signature"] = {"key_id": key.key_id, "ed25519": key.sign(canon(m))}


def resign(b, key):
    # Signed receipts: re-sign, and remember how each receipt's hash changed.
    moved = {}
    receipts = []
    for line in b["receipts"]:
        r = json.loads(line)
        if isinstance(r.get("sig"), dict):
            body = {k: v for k, v in r.items() if k not in ("sig", "v")}
            r["sig"] = {"key_id": key.key_id, "ed25519": key.sign(canon(body))}
            new = json.dumps(r, separators=(",", ":"), ensure_ascii=False)
            moved[sha(line)] = sha(new)
            line = new
        receipts.append(line)
    b["receipts"] = receipts
    # The ledger: point records at the new receipts and rebuild the chain.
    prev = b["manifest"]["chain"]["first_prev_hash"]
    heads = {}
    for row in b["ledger"]:
        rec = json.loads(row["record"])
        if rec.get("raw") in moved:
            rec["raw"] = moved[rec["raw"]]
        row["record"] = canon(rec)
        row["prev_hash"] = prev
        row["hash"] = sha(row["record"] + prev)
        prev = row["hash"]
        heads[row["seq"]] = row["hash"]
    for cp in b["checkpoints"]:
        if cp["seq"] in heads:
            cp["head_hash"] = heads[cp["seq"]]
        cp["key_id"] = key.key_id
        body = {k: cp[k] for k in ("v", "chain_id", "seq", "head_hash", "count", "time", "key_id")}
        cp["sig"] = key.sign(canon(body))
    resign_manifest(b, key)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("inp")
    ap.add_argument("out")
    ap.add_argument("--edit-event-text", help="replace the first event's text")
    ap.add_argument("--edit-finding", help="replace the first finding's explanation")
    ap.add_argument("--edit-receipt", action="store_true", help="flip the first receipt's decision")
    ap.add_argument("--truncate", type=int, default=0, help="drop the last N ledger rows")
    ap.add_argument("--resign", metavar="KEYDIR", help="re-sign with a new key made here")
    ap.add_argument("--manifest-only", action="store_true", help="re-sign only the manifest")
    a = ap.parse_args()
    with open(a.inp, encoding="utf-8") as f:
        b = json.load(f)
    if a.edit_event_text is not None:
        if not b["events"]:
            sys.exit("the bundle has no events to edit")
        b["events"][0]["text"] = a.edit_event_text
    if a.edit_finding is not None:
        b["findings"][0]["explanation"] = a.edit_finding
    if a.edit_receipt:
        r = json.loads(b["receipts"][0])
        r["decision"] = "observe" if r.get("decision") != "observe" else "block"
        b["receipts"][0] = json.dumps(r, separators=(",", ":"), ensure_ascii=False)
    if a.truncate:
        del b["ledger"][-a.truncate :]
    if a.resign:
        key = Key(a.resign)
        (resign_manifest if a.manifest_only else resign)(b, key)
        print(key.key_id)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(b, f, indent=2, ensure_ascii=False)


if __name__ == "__main__":
    main()
