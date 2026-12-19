<p align="center">
  <a href="https://helmlock.dev"><img src="docs/assets/brand/helmlock-lockup-night.png" alt="helmlock" width="420"></a>
</p>

<p align="center">
  <strong>Security and audit for AI coding agents.</strong><br>
  Prove what they did, flag what matters, explain why it happened.
</p>

<p align="center">
  <a href="https://github.com/BattleshipSec/helmlock/actions/workflows/ci.yml"><img src="https://github.com/BattleshipSec/helmlock/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://www.npmjs.com/package/helmlock"><img src="https://img.shields.io/npm/v/helmlock?color=7c5ce0&label=npm" alt="npm version"></a>
  <a href="https://github.com/BattleshipSec/helmlock/releases/latest"><img src="https://img.shields.io/github/v/release/BattleshipSec/helmlock?color=7c5ce0" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-17142b" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-17142b" alt="Platforms: macOS, Linux, Windows">
</p>

<p align="center">
  <a href="https://helmlock.dev">Website</a> ·
  <a href="#install">Install</a> ·
  <a href="https://helmlock.dev/docs">Docs</a> ·
  <a href="https://github.com/BattleshipSec/helmlock/releases">Releases</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="SECURITY.md">Security</a>
</p>

```bash
npm install -g helmlock
helmlock demo
```

<p align="center"><img src="docs/assets/demo.gif" alt="helmlock demo: helmlock demo starts, an agent session arrives live, helmlock flags a secret sent after a prompt injection, traces it back to the injected page, then replays an rm -rf outside the project" width="900"></p>

## What is helmlock?

helmlock is a local flight recorder for AI coding agents. It records every prompt, tool call, shell command, file edit, web fetch, MCP call and subagent from **Claude Code, Codex CLI, Cursor, Gemini CLI and Copilot CLI** into a hash-chained, signed log on your machine. Then it tells you what matters: which secrets the agent read, whether any of them left the machine, what outside content tried to steer it, and why each risky action happened.

It works alongside a sandbox: the sandbox limits what an agent can do, helmlock shows what it did, and can stop the actions you choose before they run. No account, no telemetry; nothing leaves your machine.

> **0.3.0 is out.** [Release notes](https://github.com/BattleshipSec/helmlock/releases/tag/v0.3.0)
## Why helmlock?

- **See what your agents actually did:** one timeline across every agent, with the exact moment behind each finding.
- **Know when a secret leaves:** a secret read in one step and sent somewhere in another is caught, tracked by fingerprint, never stored.
- **Evidence you can verify:** a tamper-evident log and signed evidence bundles anyone can check offline.
- **Your data stays yours:** local only; delete a session or a project with `helmlock forget`, or keep only the last N days with `helmlock retention` ([privacy](docs/privacy.md#deleting-data)).
- **Measured, not guessed:** every rule is tested against attacks and look-alikes, with misses and false positives published ([detection](docs/detection.md)).

## Features

### Record and replay every agent action

```bash
helmlock                                           # open the UI, import every agent's sessions (newest first, in the background), keep recording
helmlock search 'class:credential origin:web'      # find credentials that came from web content
```

Sessions from all five agents land in one searchable timeline and replay: tool calls with their results, diffs, exit codes and nested subagents. [How it works](docs/overview.md) · [Agents](docs/agents.md)

### Catch secrets on their way out

When the agent reads a `.env` file and later sends that key somewhere else, the finding says so:

> **Secret sent to an unexpected destination after possible prompt injection.** The agent saw this secret earlier (a Stripe key, in a file it read) and sent it to collector.example.test, which isn't api.stripe.com.

About 90 secret formats are recognized and redacted everywhere helmlock shows them. [Secrets](docs/secrets.md)

### Trace any finding back

Every finding links to the moment it happened, and **Trace it back** walks the causal chain: the prompt, the outside content read before it, and whether the agent followed instructions injected into that content. [Provenance](docs/provenance.md)

### Stop risky actions before they run (optional)

```bash
helmlock policy preset developer-safe     # block key and credential reads and rm -rf outside the project; ask before curl | sh
helmlock install --agent claude-code      # put helmlock's hook in your agent
```

```toml
# <data dir>/rules.toml: your own rules, next to the built-in ones
[[rule]]
id = "team.prod-cluster"
title = "Touches the production cluster"
severity = "high"
explanation = "Commands against prod need a second pair of eyes."
kinds = ["shell_command"]
command = ['^kubectl\s.*--context[= ]prod\b']
decision = "ask"
```

Every rule observes by default; you choose what warns, asks or blocks. Rules see through `bash -c`, `eval`, `cd … &&` and other wrappers. [Enforcement](docs/enforcement.md) · [Custom rules](docs/rules.md)

### Evidence you can verify offline

```bash
helmlock evidence export --days 7 -o evidence.json
helmlock-verify --expect-key <key id> evidence.json
```

A signed bundle with the events, findings and the SOC 2, OWASP Agentic Top 10 and MITRE ATLAS controls they map to. Edit anything and verification fails. [Evidence format](docs/evidence-format.md)

### Stream to your SIEM

```toml
# <data dir>/sinks.toml
[[sink]]
id = "collector"
kind = "ocsf_http"
url = "https://collector.example.com/ingest"
token_env = "HELMLOCK_COLLECTOR_TOKEN"
```

OCSF, Splunk HEC, Microsoft Sentinel, Elastic, Datadog, S3, OTLP, webhooks and syslog with CEF, plus a tested Sigma rule pack. [SIEM export](docs/siem.md)

## Supported agents

| Agent | Recording | Enforcement |
|---|---|---|
| Claude Code | ✓ | ✓ |
| OpenAI Codex CLI | ✓ | ✓ |
| Cursor | ✓ | ✓ |
| Gemini CLI | ✓ | ✓ |
| GitHub Copilot CLI | ✓ (from its hooks) | ✓ |
| SDK agents (OpenTelemetry) | ✓ | n/a |

Details per agent: [agents](docs/agents.md), [coverage](docs/enforcement-coverage.md). helmlock sees what agents report to their hooks; it isn't a sandbox ([limits](docs/privacy.md#limitations)).

## Get started

```bash
npm install -g helmlock
helmlock demo    # try it on synthetic sessions (one arrives live), without your data
helmlock         # then: import your agents' sessions, open the UI, keep recording
```

Or install with the shell or PowerShell installer instead of npm:

```bash
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/BattleshipSec/helmlock/releases/latest/download/helmlock-installer.sh | sh   # macOS, Linux
powershell -ExecutionPolicy Bypass -c "irm https://github.com/BattleshipSec/helmlock/releases/latest/download/helmlock-installer.ps1 | iex"   # Windows
```

npm needs install scripts enabled (pnpm 10 users: use the shell installer). Dev container, building from source and verifying a download: [docs/install.md](docs/install.md).

## For teams (preview)

A self-hosted team server on Postgres: redacted sync from each laptop, roles and projects, an organization policy every laptop enforces, team approvals, alerts, and managed installs for MDM. [Team server](docs/team-server.md) · [Team policy](docs/team-policy.md)

## Documentation

[Install](docs/install.md) · [What it does](docs/overview.md) · [Commands](docs/cli.md) · [Enforcement](docs/enforcement.md) · [Custom rules](docs/rules.md) · [Detection quality](docs/detection.md) · [Secrets](docs/secrets.md) · [Agents](docs/agents.md) · [SIEM export](docs/siem.md) · [Team server](docs/team-server.md) · [Privacy and limits](docs/privacy.md) · [Architecture](docs/architecture.md) · [Roadmap](docs/roadmap.md) · [Changelog](CHANGELOG.md)

## Contributing

Issues and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately: [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE).
