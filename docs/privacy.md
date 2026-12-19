# Privacy, security and limits

## Limitations

- **Hooks only see what the agent reports.** helmlock decides on the tool calls an agent sends to its hooks. Anything that runs inside an allowed program (a test script, a build step) is invisible to it, and so is any agent feature that doesn't go through a hook ([docs/enforcement-coverage.md](enforcement-coverage.md), [bypass catalog](bypass-catalog.md)).
- **If the hook crashes:** <!-- TODO(maintainer): confirm the onFailure behaviour on the real agents, then state it here. Documented design: open while every rule only observes; closed once a rule asks or blocks, where the agent has a switch for it (Claude Code and Codex `onFailure`, Cursor `failClosed`); Gemini CLI has no switch. --> see [docs/enforcement.md](enforcement.md#when-helmlock-itself-fails).
- **Enforcement in Codex CLI, Cursor, Gemini CLI and Copilot CLI is beta:** the hook formats are implemented from each agent's documentation but not yet confirmed on the real agents.
- **It isn't a sandbox.** It records, flags and can stop the actions its rules describe; it doesn't isolate the agent from your machine. Use a container or VM when you need isolation.

## Privacy and security

- **Local only.** No telemetry; the server listens only on `127.0.0.1` and needs a per-launch sign-in link.
- **The data directory holds a full copy of your transcripts**, including any secrets in them, so treat it like your shell history. It's private to your user account.
  - Linux: `~/.local/share/helmlock`
  - macOS: `~/Library/Application Support/dev.helmlock.helmlock`
  - Windows: `%LOCALAPPDATA%\helmlock\helmlock\data`
- **What redaction covers:** previews, the UI, search and exports. Redaction is pattern-based, and session titles and paths are shown as recorded.
- **Transcript content is treated as hostile:** it's never rendered as HTML, and a strict CSP is in place.
- **First import:** a few MB per second; large histories can take a minute or two. Later runs only read what's new.
- **Tamper evidence has limits:** the signing key is on the same machine, so this detects accidental or partial tampering, not a determined local attacker. Details: [docs/event-schema.md](event-schema.md).

