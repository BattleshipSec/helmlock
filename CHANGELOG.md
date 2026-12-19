# Changelog

All notable changes to helmlock are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.1] - 2026-12-19

### Added
- **The demo shows recording live.** `helmlock demo` loads its history, then plays the "Add Stripe checkout" session one transcript line every 1.5 seconds, starting a few seconds after launch. The open UI updates as it arrives, and the critical "secret sent after possible prompt injection" finding appears the moment the agent sends the key.

### Changed
- The app looks like helmlock.dev: Space Grotesk for page titles, the wordmark and the overview's numbers; crisp 1px borders and smaller corners on cards, tables and lists; monospace severity badges; the sidebar on the page background.

## [0.3.0] - 2026-12-19

### Upgrade notes
- **S3 sinks:** the `endpoint` is now checked like every other sink URL. An endpoint on a private address (a local MinIO, for example) needs `allow_private = true` in that sink, or `sinks.toml` is refused and no sink delivers until it's fixed. Sentinel's `token_url` is checked the same way.
- **Team projects:** sessions now record their git repository (the `origin` remote, without credentials, port or query), so team projects can match them. Repository names appear in local data, exports and team sync. Sessions imported earlier get it when they next change.

### Added
- **A first run opens right away.** `helmlock` / `helmlock up` starts the server and prints the sign-in link first, then imports past sessions in the background, newest first, so recent sessions show up within seconds while older history fills in. A banner in the UI shows how far it got ("Importing your past sessions: 1,240 of 5,000"), and pages refresh as sessions arrive. New endpoint `GET /api/v1/import-status` ([docs/api.md](docs/api.md)). `helmlock import` also reads the newest sessions first.

- **Delete sessions and keep them for a set time.** `helmlock forget --session ID` or `--project PATH` deletes sessions from helmlock's data (events, findings, decisions, approvals, file touches, secret sightings and the raw records only they referenced), after a confirmation. `helmlock retention --days N` keeps sessions for N days (`[retention] keep_days` in `config.toml` in the data directory); `helmlock up` applies it at start and daily. Each deletion chains a signed record, so `helmlock verify` treats that content as pruned while any other deletion still fails. A forgotten session isn't imported again. `helmlock doctor` shows the disk space used ([docs/privacy.md](docs/privacy.md#deleting-data)).
- **"The agent followed it."** When content flagged as possible prompt injection asks for something (a domain, a sensitive file, a specific command, a secret's variable name, a package) and a later action in the session does it, the finding and the causal chain say so, with the evidence: "The agent followed it: the injected text from docs.payments.test told it to send STRIPE_SECRET_KEY to stripe-verify.example.test, and 14 seconds later it did." New built-in rule `injection.followed` (high, heuristic, observes by default) and a provenance condition `followed_injection` for your own rules, usable at `ask` and `block` in the hook and at import ([docs/provenance.md](docs/provenance.md)). Common domains, the flagged site's own pages, ordinary project files, popular packages and generic commands don't count.
- **Findings in evidence bundles.** `helmlock evidence export` writes format version 2 with a `findings` section (rule id, title, severity, control ids, event id, time, explanation; redacted), covered by the manifest. Verifiers rebuild each event's findings and check them against the seal chained in the ledger, so a finding edited, added or dropped after the fact fails even if the bundle is re-signed. Findings whose text redaction later changed can't be rebuilt; for those the verifier checks that their seal is in the chain. Version 1 bundles still verify ([docs/evidence-format.md](docs/evidence-format.md)).
- **`--expect-key`** for `helmlock-verify` and `helmlock evidence verify` (and an "Expected signing key" box in `verify.html`): verification fails unless the bundle was signed by the key id, fingerprint or public key you give. Without it, the output says the bundle is self-attested and shows the key's fingerprint to compare.
- **`helmlock-verify` ships in releases:** archives for every target plus shell and PowerShell installers.
- **`helmlock verify` covers findings, decisions, approvals and integrity events.** Each one written is sealed into the ledger (a hash of its row), and `verify` recomputes the tables and reports a row edited, deleted or added outside helmlock. Existing rows are sealed once on the first start after upgrading, and reported as such ([docs/event-schema.md](docs/event-schema.md)).
- A **Control tags** setting in the session replay and on the Findings page. SOC 2, OWASP and ATLAS chips are hidden by default in the app; exports, evidence bundles and SIEM output still carry every control.

### Changed
- The causal chain's "Secret seen here" is the closest earlier place in the same session where the agent saw the secret (it used to be the first sighting ever, possibly in another session). Other sightings are listed in a collapsed "Also seen" line; the API adds `also_seen` to that step and `followed` to the chain.
- The session replay shows one findings card per event: the most severe finding first, the other rules it matched under "Also matched".
- The exit-code note moved from the replay's toolbar into a tooltip on each exit-code chip (keyboard-focusable).
- The causal chain uses the Violet night theme's tokens instead of fixed colors.
- The `developer-safe` preset asks before reading `.env` files (it used to warn).
- **Phones and narrow windows:** the session header, the replay's cards, the Sessions, Findings and Files tables and the overview's top findings no longer squeeze text to a word per line, overlap, or scroll sideways at phone widths; columns that don't fit move under the main text instead.
- Risk badges and other risk-colored text are darker in light mode (and lighter in dark mode) so they meet WCAG AA contrast.
- Approvals, Team approvals, Your computers and Access log use the same page header and tables as the other pages. The team sign-in page follows dark mode.

### Security
- **Rules see inside wrappers.** Policy rules now match the commands inside `bash -c`/`sh -lc` (and zsh, dash, ksh), `eval`, `powershell -EncodedCommand`, base64 piped to a shell, `find -exec` and variables assigned on the same line, with the same unwrapping self-protection already used. `bash -c 'rm -rf ~'`, `sh -c 'git push --force'`, `eval "rm -rf ~"` and `F=.env; cat $F` used to match no rule. Evidence shows the command line as written.
- **`cd` first:** after `cd DIR`, relative paths are also checked against `DIR`, so `cd ~ && rm -rf Documents` counts as a delete outside the project.
- **A crash in the hook outside the decision** fails closed when your policy asks or blocks anywhere (the `[fail]` mode, as for a decision that crashed). It used to always let the action run. With every rule observing, it still never stops the agent.

### Fixed
- The skills scanner checks the agents' hook configurations: project and home `.claude/settings.json` and `settings.local.json`, Codex and Cursor `hooks.json`, Gemini `settings.json`, and Copilot `hooks/`. Every hook command runs through the policy rules. It also checks command-like lines in skill prose (a pipe into a shell, `curl`/`wget` with a URL, `rm -rf`, a base64 decode) and every line of skill scripts. Text asking to send a secret file or credential to a URL is flagged as at least medium. The text summary counts low findings separately ("0 flagged, 1 low"), so no finding is invisible.
- Reading a secret file by reference in an upload (`curl -d @.env`, `--data-binary @f`, `-F name=@f`, `-T f`, `wget --post-file=f`) counts as reading that file, so `developer-safe` asks, as it does for `cat .env`.
- `bypass.no-verify` matches `git commit -n` (not `git push -n`, a dry run), and a commit message in quotes before `--no-verify` no longer hides it.
- `network.upload` matches when the data flag comes first (`curl -d @file https://…`, `curl --data-binary @f url`).
- Secret files: `secret-read.env-file` covers `.envrc`, `*.tfvars` and `secrets.yml`; `secret-read.key-files` covers the GitHub CLI's `hosts.yml` and coding agents' credential files. Paths are read from Glob and Grep inputs, `--include=` filters, and MCP inputs (`paths` arrays, `file://` URIs, `cmd` strings).

## [0.2.0] - 2026-12-19

The first public release. 0.1.0 was never published, so 0.2.0 includes everything below.

### Added

**Recording and replay**
- Import of Claude Code sessions, past and live, from `~/.claude/projects` on macOS, Linux and Windows: subagents, edits with diffs, spilled long outputs and best-effort exit codes. Raw records are kept compressed, so history survives Claude Code's transcript cleanup.
- OpenAI Codex CLI, Gemini CLI and Cursor (CLI and IDE) sessions import and replay alongside Claude Code's; GitHub Copilot CLI sessions are replayed from its hooks ([docs/agents.md](docs/agents.md)).
- OpenTelemetry input: `helmlock up` receives OTLP/HTTP (protobuf or JSON) on 127.0.0.1:4318, so SDK-based agents (OTel GenAI, OpenInference) show up in the same UI. `setup claude-code --otel` sends Claude Code's telemetry there without overwriting existing OpenTelemetry settings.
- An optional Claude Code hook (`helmlock setup claude-code`) for sub-second live updates; hook and transcript reports of the same action merge into one event.
- A local web UI on `127.0.0.1`: a security overview as the home screen (risky actions, secret reads, prompt injection, new domains and MCP servers, log integrity), sessions and a replay with tool cards, inline diffs and nested subagents, keyboard navigation and a command palette (Ctrl/Cmd+K), full-text search with filters, findings, a files view, a Tools page, and live updates.
- Causal chains: from any risky event, "Trace it back" shows the prompt, the outside content read before it (possible prompt injection and its source highlighted) and the reasoning that led to it.
- Every event carries OpenTelemetry-compatible trace and span ids, a surface (operational, cognitive, contextual), derived context (domains, SQL), a data class (secret, credential store, personal data, source code, config) and an origin (you, a project file, a file outside the project, the web, an MCP server, command output, the agent). All are searchable (`surface:`, `class:`, `origin:`) and the event format has a published JSON Schema.
- Export of a session as a self-contained offline HTML report (strict CSP, no network), Markdown or JSON, redacted by default.
- A tamper-evident ledger: a hash chain over every ingested record, Ed25519-signed checkpoints, and `helmlock verify`.

**Detection**
- Risk rules for secret reads, destructive commands (`rm -rf` outside the project, force pushes, `git reset --hard`, DROP and TRUNCATE, infrastructure and disk commands), remote code execution (`curl | sh`, decode-and-run, `eval`), uploads and new domains, package installs, publishes and new MCP servers, changed MCP tool descriptions and server versions, large database reads, and edits to CI, agent and shell-startup files.
- Rules for persistence (cron, launchd, systemd, Windows scheduled tasks and Run keys, login items, git hooks, editor startup tasks, SSH authorized_keys), privilege escalation (sudo, setuid and capabilities, sudoers, container escapes, system directories, library preloading), credential access (browser password and cookie stores, cloud CLIs printing tokens, cloud metadata endpoints), reconnaissance (environment dumps, network scans, system secrets, disk-wide secret searches), security bypass (`--no-verify`, hooks or shell history switched off, firewall or antivirus off, world-writable files, agents set to approve themselves), database changes (DELETE or UPDATE without WHERE, migrations against remote hosts) and supply chain (installs from URLs or other registries, look-alike package names).
- Session-aware rules: the lethal trifecta (private data and, from elsewhere, untrusted content read, then data sent out), a secret sent somewhere other than its own service after a possible prompt injection, poisoned agent instructions (memory, skill and command files changed; injection-like text written to instructions; instructions changed right after untrusted content), runaway loops (`[limits]` in `rules.toml`), and personal data sent out (checked card numbers, US SSNs, UK National Insurance numbers, IBANs, or contact details in bulk).
- Prompt-injection detection in content the agent read, with low, medium or high confidence (instruction overrides, fake role turns, hidden characters, encoded payloads, hidden HTML).
- Secret exposure tracking: a secret the agent read and later sent over the network, to an MCP server or into a file is flagged, tracked by keyed fingerprint only. Secrets sent by reference (`curl -d @.env`, `$TOKEN`) count.
- Secret detection for about 90 kinds of credentials (cloud, AI, payment, code hosting, CI and package registries, observability, chat and webhooks, database tokens and connection strings, private keys, JWTs) plus high-entropy values assigned to credential-like names ([docs/secrets.md](docs/secrets.md)).
- Every rule is tagged with the SOC 2, OWASP Agentic Top 10 and MITRE ATLAS controls its findings are evidence for, verified against the official sources ([docs/controls.md](docs/controls.md)). Filter findings by control.
- Each rule's precision and recall on a synthetic corpus, with known misses and false positives, are published in [docs/detection.md](docs/detection.md) and enforced in CI.
- Custom rules in TOML, including conditions on the session's history (`[rule.context]`), data classes and origins.
- `helmlock skills`: scans skills, slash commands, subagents, plugins, Cursor rules and MCP configurations for risky commands, downloads, obfuscation and injection-like text, and lists what's new or changed since the last scan.
- `helmlock canary add`: a decoy credential file; reading it or sending its value is a critical finding.

**Enforcement**
- Every rule can `observe` (the default), `warn`, `guide`, `ask` or `block` before a tool runs, per rule in `rules.toml`. Each built-in rule tells the agent what to do instead.
- Supported in Claude Code, Codex CLI, Cursor, Gemini CLI and Copilot CLI.
- `helmlock install` and `uninstall [--restore-backup]` for all five agents (backed up, idempotent, `--dry-run`).
- Presets (`observe-everything`, `developer-safe`, `strict`, each listing what it doesn't stop), `helmlock policy set`, `policy test` and `policy simulate`, which replays your recorded history through a candidate policy with the hook's own logic.
- Approvals: when a rule asks and the agent can't prompt, helmlock asks you instead, through an Approvals page, desktop notifications or `helmlock approve`, with grants for one call, the session or a time window.
- `helmlock pause` and `resume` (enforcement only; recording continues).
- Signed receipts for every decision, chained in the ledger.
- `helmlock doctor` checks each agent's hooks (`--fix` reinstalls them), `helmlock coverage` shows what helmlock sees in each agent, and `helmlock discover` lists the agents on this machine and whether they're hooked.

**Export and evidence**
- SIEM export, durable and off the hook path: OCSF (file, HTTP), an S3-compatible archive, OTLP logs, Standard Webhooks, Splunk HEC, Elastic, Datadog, Microsoft Sentinel and syslog over TLS with CEF; `helmlock sinks list|test|flush`.
- A Sigma detection pack (`content/`) with tested fixtures, pipelines for Splunk, Sentinel and Elastic, a Splunk dashboard and Sentinel hunting queries.
- Signed evidence bundles (`helmlock evidence export`), checked offline with the standalone `helmlock-verify` or `verify.html`.

**Team server (preview)**
- `helmlock server` on Postgres: accounts, organizations, roles and projects with row-level security, encryption at rest with per-organization keys, retention, an access log, and a team UI.
- `helmlock login`, `logout` and `sync` (redacted data only), with per-device chain verification on the server.
- An organization's signed policy floor, time-limited exemptions, team approvals, Slack and webhook alerts, and OTLP export.
- Managed installs for MDM: `helmlock install --managed` and `helmlock doctor --managed`, with sample scripts for Jamf, Kandji, Intune and Linux.
- A distroless, non-root Docker image and `compose.yaml`.

**Packaging**
- Binaries for macOS, Linux and Windows, shell and PowerShell installers, and the npm package `helmlock`.
- `helmlock demo` (synthetic sessions in a throwaway folder) and `helmlock purge` (deletes only helmlock's own files, after confirmation).

### Changed
- The project is named **helmlock** (helmlock.dev, github.com/BattleshipSec/helmlock); environment variables are `HELMLOCK_*`. Hook entries, data directories, database files and environment variables from its earlier working names keep working (with a one-line deprecation warning), and evidence bundles exported under them still verify.
- `helmlock setup claude-code` installs a synchronous pre-tool hook, so policy can act before a tool runs. Re-run it after upgrading.
- First imports are about 18× faster.
- References and placeholders (`${VAR}`, `<your-key>`, `os.environ[…]`) and names about a secret (`secret_name`, `password_hash`) are no longer reported as secrets. Existing data is re-redacted once on upgrade, and existing events are classified once.

### Fixed
- The local app no longer logs a 404 in the browser console on every page load.
- `${VAR}` in a command no longer splits it at the braces (this affected every rule).
- On Windows, every hook call no longer waits about 2 seconds for a file lock.
- `helmlock policy test --read <path>` and `helmlock search` no longer count as reading the path they ask about.
- `helmlock sync` on a computer with nothing imported yet still fetches the organization's policy.
- `helmlock policy set` creates the data directory on a new machine instead of failing.
- `Cargo.lock` no longer pins yanked crates.

### Security
- Release artifacts carry GitHub build provenance (artifact attestations).
- Self-protection, always on and enforced during a pause: agents can't read helmlock's data, change the policy, remove or switch off its hooks, replace its binary, or run its state-changing commands, including through `sh -c`, `eval`, encoded PowerShell, `cmd /c`, base64 piped to a shell, and variables assigned on the same command line ([docs/bypass-catalog.md](docs/bypass-catalog.md)).
- Tool calls that ran without reaching an installed hook, and hooks removed from an agent's settings, are recorded as integrity findings.
- Pre-tool hooks fail closed once a rule asks or blocks, where the agent allows it; a broken `rules.toml` falls back to the last good policy.
- An `ask` rule added after the hooks were installed could let an action run unasked when the agent killed the hook at its timeout. The hook now knows its time limit and denies instead of waiting past it, and `policy set` and `policy preset` update installed hooks to match.
- Rewriting a session's hook spool to hide earlier activity is detected and fails closed.
- The data directory is created owner-only even when `helmlock install` is the first command run.
- Transcript content is never rendered as HTML, and the UI and exports use a strict CSP. The only state-changing local endpoint (approvals) checks a CSRF token and the origin.
