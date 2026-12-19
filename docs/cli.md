# Command reference


| Command | What it does |
|---|---|
| `helmlock` / `up [--port N] [--no-open] [--otlp-port N] [--no-otlp]` | Serve the UI on 127.0.0.1 and print the sign-in link right away, import every agent's past sessions in the background (newest first, with progress in the UI), keep recording, and receive OpenTelemetry on 127.0.0.1:4318 ([docs/otel.md](otel.md)). |
| `import [--path DIR]` | Import only. |
| `search "<query>"` | Search from the terminal, e.g. `'.env risk:high'` ([syntax](api.md)). |
| `export <session> [--format html\|md\|json]` | Export a session (redacted). |
| `verify` | Check the tamper-evident ledger. |
| `setup claude-code [--remove]` | Optional hook for sub-second live updates. It only touches its own entries and keeps a backup. |
| `setup claude-code --otel [--remove]` | Send Claude Code's OpenTelemetry events to helmlock's receiver. Refuses if OpenTelemetry is already configured. |
| `doctor` | Diagnose setup problems, including each agent's hooks (`--fix` reinstalls missing or outdated ones). |
| `demo` | Six synthetic sessions in a throwaway temp folder; one ("Add Stripe checkout") arrives live a few seconds after start, the way a running agent does. Your data is never touched. |
| `purge [--yes]` | Delete helmlock's own data after a typed confirmation. |
| `forget --session ID [--yes]` / `forget --project PATH [--yes]` | Delete one session, or every session recorded in a project directory, from helmlock's data, after a confirmation. `verify` keeps passing: the ledger records a signed note of the deletion ([docs/privacy.md](privacy.md#deleting-data)). |
| `retention [--days N \| --off]` | Show or set how long sessions are kept (`[retention] keep_days` in `config.toml` in the data directory). `helmlock up` deletes older sessions when it starts and daily; setting it applies it right away. |
| `policy test '<command>'` | Show what your policy would decide for an action (also `--read PATH`, `--url URL`), without running it ([docs/enforcement.md](enforcement.md)). |
| `policy simulate [--preset X] [--set rule=decision]` | Replay your recorded history through a candidate policy: what each rule would have done ([docs/enforcement.md](enforcement.md)). |
| `policy preset [NAME]` / `policy set RULE DECISION` | Switch to a preset (`observe-everything`, `developer-safe`, `strict`) or set one rule, after showing the simulation. Hooks already installed in your agents are updated to match (fail-closed, and time to wait for approvals). |
| `pause [--for 30m]` / `resume` | Suspend enforcement (not recording) for a while, at most 24 hours. |
| `approve [ID] [--deny] [--scope once\|session\|window]` | Answer an approval request, with the code `helmlock up` shows ([docs/approvals.md](approvals.md)). Needs your own terminal. |
| `install [--agent X] [--dry-run] [--remove]` | Install helmlock's hooks in Claude Code, Codex CLI, Cursor, Gemini CLI and Copilot CLI, so your policy decides before tool calls. `--managed` (as root or administrator) is the system-wide install for MDM ([docs/managed-install.md](managed-install.md)); check it with `doctor --managed`. |
| `uninstall [--agent X] [--restore-backup]` | Take helmlock's hooks out again; `--restore-backup` puts back the file as it was before install, if it hasn't changed since. |
| `coverage [--markdown\|--json]` | What helmlock sees and can do in each agent ([docs/enforcement-coverage.md](enforcement-coverage.md)). |
| `discover [--json]` | AI agents on this machine, which are running, their MCP servers, and whether helmlock's hooks are in place (read-only). |
| `skills [--project DIR] [--json] [--all]` | Scan the agent extensions on this machine and in a project (skills, slash commands, subagents, plugins, Cursor rules, MCP and hook configurations) for risky commands (in code, prose and hook settings), requests to send secrets, obfuscation and injection-like text, and list what's new or changed since the last scan (read-only, no network). |
| `evidence export --session ID\|--days N` / `evidence verify FILE` | A signed evidence bundle, verifiable offline with `helmlock-verify` or `crates/verify/verify.html` ([docs/evidence-format.md](evidence-format.md)). |
| `canary add [--kind aws\|env\|ssh\|npm] [--path P]` / `canary list` / `canary remove ID` | Write a decoy credential file (never over an existing one): reading or sending it is a critical finding. `remove` deletes the file only if it is unchanged. |
| `hook-fields [--agent X]` | List the event and field names (never values) helmlock received from an agent's hooks; safe to share. |
| `sinks list\|test ID\|flush` | SIEM export: delivery state, a test event, or deliver now ([docs/siem.md](siem.md)). |
| `server run\|add-user\|add-org\|add-member\|…` | Preview: run and administer a team server on Postgres, with encryption at rest and retention ([docs/team-server.md](team-server.md)). `server policy push` and `server exemptions` manage an organization's signed policy ([docs/team-policy.md](team-policy.md)). |
| `login <server>` / `logout` | Preview: connect this computer to a team server (browser approval), or disconnect and revoke it ([docs/team-server.md](team-server.md)). Login pins the organization's policy key. |
| `sync` | Upload new activity to the team server now (redacted; `up` does it every 30 s while logged in), and fetch the organization's signed policy. |
| `exempt request --rule R [--for 7d] --reason …` / `exempt list` | Ask your organization for a time-limited exemption from one of its rules, or list those in force ([docs/team-policy.md](team-policy.md)). |

Environment: `HELMLOCK_CLAUDE_DIR` (default `~/.claude`), `HELMLOCK_DATA_DIR`, `HELMLOCK_LOG`.


Every command has `--help`.
