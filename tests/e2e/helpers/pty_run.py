"""Run a command under a pseudo-terminal and answer its prompts.

Usage: pty_run.py N LINE1 .. LINEN CMD ARGS..., typing each LINE when the
command stops at a prompt. Prints what the command wrote; exits with its
code. With PT_DETACH=<file>, it first detaches like a background script
(double fork, new session: no longer a descendant of whoever started it)
and writes the exit code and output to that file instead.
Part of the protect e2e tests (tests/e2e/helpers/protect.sh)."""
import os, pty, select, sys, time

result = os.environ.pop("PT_DETACH", "")
if result:
    if os.fork():
        sys.exit(0)
    os.setsid()
    if os.fork():
        os._exit(0)
n = int(sys.argv[1])
lines, cmd = sys.argv[2:2 + n], sys.argv[2 + n:]
pid, fd = pty.fork()
if pid == 0:
    os.execvp(cmd[0], cmd)
out, deadline = b"", time.time() + 20
while time.time() < deadline:
    r, _, _ = select.select([fd], [], [], 0.3)
    if r:
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        out += chunk
    elif lines and out.rstrip().endswith((b":", b"]", b"?")):
        os.write(fd, (lines.pop(0) + "\n").encode())
_, status = os.waitpid(pid, 0)
code = os.waitstatus_to_exitcode(status)
text = out.decode("utf-8", "replace")
if result:
    with open(result + ".tmp", "w") as f:
        f.write(f"{code}\n{text}")
    os.rename(result + ".tmp", result)
    os._exit(0)
sys.stdout.write(text)
sys.exit(code)
