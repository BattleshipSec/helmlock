# Privacy, security and limits

## Limitations

- **Hooks only see what the agent reports.** helmlock decides on the tool calls an agent sends to its hooks. Anything that runs inside an allowed program (a test script, a build step) is invisible to it, and so is any agent feature that doesn't go through a hook ([docs/enforcement-coverage.md](enforcement-coverage.md), [bypass catalog](bypass-catalog.md)).
- **If the hook crashes:** <!-- TODO(maintainer): confirm the onFailure behaviour on the real agents, then state it here. Documented design: open while every rule only observes; closed once a rule asks or blocks, where the agent has a switch for it (Claude Code and Codex `onFailure`, Cursor `failClosed`); Gemini CLI has no switch. --> see [docs/enforcement.md](enforcement.md#when-helmlock-itself-fails).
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
- **How much space it uses:** `helmlock doctor` prints a `Storage:` line (database, free space SQLite reuses, hook spool, stored content) and the retention setting.
- **Tamper evidence has limits:** the signing key is on the same machine, so this detects accidental or partial tampering, not a determined local attacker. Details: [docs/event-schema.md](event-schema.md).

## What's kept, and deleting data

**What's kept.** By default helmlock keeps every imported session until you delete it: its events (redacted previews), findings, decisions and approvals, file touches, secret sightings (keyed fingerprints, never values), the raw source records and full tool outputs (unredacted, compressed), and the tamper-evident ledger, which holds hashes, ids, timestamps and source file names, not content.

### Deleting data

- **One session:** `helmlock forget --session ID` (ids are in the UI and in `helmlock search` output).
- **A project:** `helmlock forget --project PATH` deletes every session recorded in that directory (as the agent saw it).
- **Everything:** `helmlock purge`.

`forget` asks for confirmation (`--yes` skips it; without a terminal it refuses). It deletes the sessions' events, findings, decisions, approvals, file touches, secret sightings, search entries, quarantined records, and every stored blob only those sessions referenced (raw records, full outputs). Deleted pages are overwritten in the database file; the file doesn't shrink, SQLite reuses the space.

What stays:
- **Ledger records** (hashes and ids, plus the source file name, which can contain the project path) and a **signed deletion record** naming the forgotten session ids and how many records they had. The ledger is append-only, and these are what keep `helmlock verify` meaningful: content covered by a signed deletion counts as pruned, while content deleted any other way still fails ([event-schema.md](event-schema.md#deliberate-deletions)).
- **Integrity events** (pauses, removed hooks), which are about helmlock, not the session's content, and the inventory of tools and MCP servers.
- **Your agent's own transcripts.** helmlock never touches them. A session you forget isn't imported again, even if its transcript is still on disk or grows.
- **A team server's copy.** Activity already synced to a team server stays there under the organization's retention.

### Retention

`helmlock retention --days 90` keeps sessions for 90 days: it writes `[retention] keep_days = 90` to `config.toml` in the data directory and deletes older sessions right away. `helmlock up` applies it again when it starts and once a day while it runs. A session's age is its last activity. `helmlock retention --off` (the default) keeps everything; `helmlock retention` shows the setting. Retention deletes the same data as `forget` and chains one signed deletion record per pass. Unlike `forget`, it doesn't stop a session that becomes active again from being recorded. Agents can't run `forget` or `retention` (self-protection).
