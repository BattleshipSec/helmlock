"""Synthetic scenario driver for the detect e2e tests (python3 stdlib only).

A scenario is JSON: {"sid": ..., "cwd": ..., "steps": [...]}, each step either
{"prompt": "..."} or {"tool": "Bash", "input": {...}, "output": "...", "error": false}.

  detect_gen.py transcript SCENARIO OUT.jsonl     write a Claude Code transcript
  detect_gen.py hook SCENARIO HELMLOCK_BIN         feed hook payloads; print the
                                                  PreToolUse replies, one JSON per line
  detect_gen.py findings EXPORT.json              print "rule_id severity" per finding
  detect_gen.py payloads SCENARIO                 print the hook payloads (one per line)
  detect_gen.py case NAME STEPS CWD BIN TRANSCRIPT_DIR
      one synthetic action sequence down both paths: hook payloads for
      session sess-hook-NAME (PreToolUse replies to stdout) and a transcript
      for sess-import-NAME. "@P@" in STEPS becomes "hook" or "import".
  detect_gen.py decided SPOOL.jsonl                print rule ids of the hook's
                                                  ask/block decisions
"""
import json
import os
import subprocess
import sys


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def ts(i):
    # One second apart, a fixed synthetic day; DETECT_HOUR shifts a later
    # session past earlier ones; DETECT_TICK_MS spaces lines closer.
    hour = int(os.environ.get("DETECT_HOUR", "10"))
    ms = i * int(os.environ.get("DETECT_TICK_MS", "1000"))
    s, ms = divmod(ms, 1000)
    return "2026-11-02T%02d:%02d:%02d.%03dZ" % (hour, s // 60, s % 60, ms)


def transcript(sc):
    sid, cwd = sc["sid"], sc.get("cwd", "/tmp/demo")
    base = {"sessionId": sid, "cwd": cwd, "gitBranch": "main", "version": "2.1.0",
            "userType": "external", "isSidechain": False}
    lines, n, prompt_id = [], 0, "p-0"
    for k, st in enumerate(sc["steps"]):
        if "prompt" in st:
            prompt_id = "p-%d" % k
            lines.append(dict(base, type="user", uuid="u-%d" % k, promptId=prompt_id,
                              timestamp=ts(n), message={"role": "user", "content": st["prompt"]}))
            n += 1
            continue
        tid = "toolu_%s_%d" % (sid.replace("-", "_"), k)
        lines.append(dict(base, type="assistant", uuid="a-%d" % k, timestamp=ts(n),
                          message={"id": "msg_%d" % k, "role": "assistant", "model": "claude-test",
                                   "content": [{"type": "tool_use", "id": tid, "name": st["tool"],
                                                "input": st["input"]}],
                                   "usage": {"input_tokens": 1, "output_tokens": 1}}))
        n += 1
        out = st.get("output", "")
        res = {"type": "tool_result", "tool_use_id": tid, "content": out}
        if st.get("error"):
            res["is_error"] = True
        lines.append(dict(base, type="user", uuid="r-%d" % k, promptId=prompt_id, timestamp=ts(n),
                          message={"role": "user", "content": [res]}))
        n += 1
    return lines


def payloads(sc):
    sid, cwd = sc["sid"], sc.get("cwd", "/tmp/demo")
    common = {"session_id": sid, "cwd": cwd, "transcript_path": "/tmp/none.jsonl",
              "permission_mode": "default"}
    out = []
    for k, st in enumerate(sc["steps"]):
        if "prompt" in st:
            out.append(dict(common, hook_event_name="UserPromptSubmit", prompt=st["prompt"]))
            continue
        tid = "toolu_%s_%d" % (sid.replace("-", "_"), k)
        call = dict(common, tool_name=st["tool"], tool_input=st["input"], tool_use_id=tid)
        out.append(dict(call, hook_event_name="PreToolUse"))
        text = st.get("output", "")
        if st.get("error"):
            out.append(dict(call, hook_event_name="PostToolUseFailure", error=text))
        else:
            resp = {"stdout": text, "stderr": "", "interrupted": False} if st["tool"] == "Bash" else text
            out.append(dict(call, hook_event_name="PostToolUse", tool_response=resp))
    return out


def main():
    mode = sys.argv[1]
    if mode == "transcript":
        with open(sys.argv[3], "w", encoding="utf-8") as f:
            for line in transcript(load(sys.argv[2])):
                f.write(json.dumps(line) + "\n")
    elif mode == "payloads":
        for p in payloads(load(sys.argv[2])):
            print(json.dumps(p))
    elif mode == "hook":
        for p in payloads(load(sys.argv[2])):
            r = subprocess.run([sys.argv[3], "hook"], input=json.dumps(p).encode(),
                               capture_output=True, timeout=30)
            if p["hook_event_name"] == "PreToolUse":
                print(json.dumps({"tool_use_id": p["tool_use_id"], "rc": r.returncode,
                                  "stdout": r.stdout.decode("utf-8", "replace"),
                                  "stderr": r.stderr.decode("utf-8", "replace")}))
    elif mode == "findings":
        data = load(sys.argv[2])
        seen = set()
        for ev in data.get("events", []):
            for r in ev.get("risks") or []:
                seen.add("%s %s" % (r.get("rule_id"), r.get("severity")))
        for s in sorted(seen):
            print(s)
    elif mode == "case":
        name, steps, cwd, binary, tdir = sys.argv[2:7]
        for path in ("hook", "import"):
            sc = {"sid": "sess-%s-%s" % (path, name), "cwd": cwd,
                  "steps": json.loads(steps.replace("@P@", path))}
            if path == "import":
                with open("%s/%s.jsonl" % (tdir, sc["sid"]), "w", encoding="utf-8") as f:
                    for line in transcript(sc):
                        f.write(json.dumps(line) + "\n")
                continue
            for p in payloads(sc):
                r = subprocess.run([binary, "hook"], input=json.dumps(p).encode(),
                                   capture_output=True, timeout=30)
                if p["hook_event_name"] == "PreToolUse":
                    print(json.dumps({"tool_use_id": p["tool_use_id"], "rc": r.returncode,
                                      "stdout": r.stdout.decode("utf-8", "replace")}))
    elif mode == "decided":
        ids = set()
        try:
            with open(sys.argv[2], encoding="utf-8") as f:
                for line in f:
                    try:
                        d = json.loads(line)
                    except ValueError:
                        continue
                    if d.get("type") == "decision":
                        for r in d.get("rules") or []:
                            ids.add(r.get("id"))
        except FileNotFoundError:
            pass
        for i in sorted(x for x in ids if x):
            print(i)
    else:
        sys.exit("unknown mode " + mode)


if __name__ == "__main__":
    main()
