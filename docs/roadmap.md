# Roadmap


What comes next is a plan, not a promise; priorities may change.

**v0.3: credibility, first run and data control (released 2026-12-19)**
- [x] A first run opens the UI right away and imports history in the background, newest first, with a progress banner.
- [x] Delete sessions or projects (`helmlock forget`), local retention (`helmlock retention`), disk use in `helmlock doctor`.
- [x] Findings in signed evidence bundles, `--expect-key` for verifiers, ledger seals for findings, decisions and approvals.
- [x] Rules see through wrappers (`bash -c`, `eval`, decoded payloads); "the agent followed it" for prompt injection; 81 built-in rules, each measured.
- [x] The skills scanner reads hook configurations and command-like prose; uploads of secret files count as secret reads.
- [x] Self-protection reads commands the way the shell runs them (fewer false positives, three gaps closed).

**v0.2: security core and more agents (released 2026-12-19)**
- [x] Security overview home screen; causal chains; prompt-injection detection with confidence; secret exposure tracking; MCP and tool inventory.
- [x] Verified SOC 2 and OWASP Agentic Top 10 control tags on every rule ([docs/controls.md](controls.md)).
- [x] OpenAI Codex CLI, Gemini CLI and Cursor; an OpenTelemetry receiver for SDK-based agents.
- [x] Event model v2: OpenTelemetry trace and span ids, AgentTrace surfaces, a published JSON Schema.
- [x] About 18× faster first import.
- [x] First public release: binaries for macOS, Linux and Windows, the shell and PowerShell installers, and `npx helmlock`. Homebrew is off for now.
- [ ] `setup` for the Codex, Gemini CLI and Cursor hooks; gRPC and compressed OTLP.
- [ ] Redact session titles, project paths and branch names too.
- [ ] Signed and notarized binaries for macOS and Windows.

**v1.0: self-hostable team server (released as a preview in 0.2.0; see [docs/team-server.md](team-server.md))**
- [x] Decisions: Apache-2.0, raw records never sync, visibility rules, the [threat model](threat-model.md).
- [x] Storage: Postgres (one schema per organization) and S3-compatible blobs, behind the same interfaces as SQLite ([docs/storage.md](storage.md)).
- [x] `helmlock server`: accounts, organizations, roles, projects, per-user visibility enforced by Postgres, an append-only access log.
- [x] Encryption at rest with per-organization keys.
- [x] Retention policies per organization.
- [x] `helmlock login` / `logout` (browser device approval, revocable per-device tokens).
- [x] Client-side-redacted sync (`helmlock sync`, and in the background while `helmlock up` runs).
- [x] Per-device chain verification on the server (gaps, breaks, rewrites and later edits are reported).
- [x] The team UI: sign-in, org switcher, every page scoped to what you may see, your computers, the access log for admins.
- [x] Filtering by developer and project in the team UI.
- [x] A Docker image (distroless, non-root) and `compose.yaml`; CI runs two laptops syncing through it and scans the image.
- [x] Slack and signed-webhook alerts; OTLP exports with trace and span ids and control tags.

**Enforcement, approvals and SIEM export (released in 0.2.0; see [docs/enforcement.md](enforcement.md))**
- [x] Policy decisions (observe, warn, guide, ask, block) in Claude Code, with receipts in the ledger, fail modes, `pause`, and `policy test` ([docs/enforcement.md](enforcement.md)). Observe stays the default.
- [x] The same decisions in Codex CLI, Cursor and Gemini CLI, with `helmlock install` for all five agents and Copilot CLI.
- [x] GitHub Copilot CLI (decisions and replay from its hooks), `helmlock uninstall --restore-backup`, a coverage table generated from the code, and `helmlock discover` for agents running without helmlock.
- [x] Measured hook latency: p99 under 10 ms on Linux, measured on every CI run on Linux, macOS and Windows.
- [x] Presets (`developer-safe`, `strict`), each listing what it doesn't stop, and a policy simulator that replays your history before you change anything.
- [x] Provenance-aware rules, for example "no secret leaves after a prompt injection" ([docs/provenance.md](provenance.md)); tampering with a session's history is detected.
- [x] Informed approvals: the agent's own prompt where it has one, otherwise helmlock asks (an Approvals page, announced on every page of the UI and in the tab title, desktop notifications, `helmlock approve`), each showing why the agent wants to act, with grants and signed receipts; the session replay shows every decision on its event ([docs/approvals.md](approvals.md)).
- [x] Self-protection: agents can't read helmlock's data, change your policy, remove its hooks or run its state-changing commands, even while paused ([docs/self-protection.md](self-protection.md)).
- [x] Hook integrity in `helmlock doctor` (with `--fix`), a settings watcher in `helmlock up`, and findings for tool calls that ran without a decision ([bypass catalog](bypass-catalog.md)).
- [x] SIEM export framework: OCSF (file, HTTP), S3 archive, OTLP and Standard Webhooks, durable and off the hook path ([docs/siem.md](siem.md)).
- [x] SIEM destinations: Splunk HEC, Microsoft Sentinel (ASIM, with a DCR template), Elastic (ECS), Datadog, and syslog over TLS with CEF.
- [x] A tested Sigma detection pack (`content/`), with pipelines for Splunk, Sentinel and Elastic.
- [x] Detection v2: about 90 secret types behind a keyword prefilter, data classes and origins on every event, persistence, privilege-escalation, credential-access, reconnaissance, bypass, database and supply-chain rules, the lethal trifecta, poisoning, runaway limits and personal-data checks, `helmlock skills`, and per-rule precision and recall on a synthetic corpus ([docs/detection.md](detection.md)).
- [x] Signed evidence bundles with a standalone verifier (`helmlock-verify`, `verify.html`), canary files, and an AARM self-assessment ([docs/aarm.md](aarm.md)).
- [x] Signed team policy: an organization's policy floor (signed, pinned at login, verified at sync), exemptions with expiry, decisions and approvals synced, and checkpoint anchoring that detects a chain cut back after a sync ([docs/team-policy.md](team-policy.md)).
- [x] Team approvals: a rule can send an `ask` to the team; an owner or admin other than the requester answers on the team server (Slack gets a link), and the requester's computer accepts only the server's signed answer ([docs/approvals.md](approvals.md)).
- [x] Managed installs for MDM: `helmlock install --managed` writes each agent's managed hooks, a root-owned binary and a pinned `managed.toml` (with sample Jamf, Kandji, Intune and Linux scripts); `helmlock doctor --managed` checks it ([docs/managed-install.md](managed-install.md)).

**Later**
- [ ] External witnesses for the ledger (timestamping or transparency logs).
- [ ] Team tier: SSO/SAML and SCIM, central SIEM forwarding, long retention, an independent timestamp witness, and compliance report packs.

