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
helmlock
```

helmlock is a local flight recorder for AI coding agents: what they ran, what secrets they read, and whether any left the machine. It records every prompt, tool call, shell command, file edit, web fetch, MCP call and subagent from Claude Code, Codex CLI, Cursor, Gemini CLI and Copilot CLI into a hash-chained, signed log on your computer, flags what matters, and can stop risky actions before they run. It works alongside a sandbox: the sandbox limits what an agent can do, helmlock shows what it did. Nothing leaves your machine.

> **0.2.0 is out.** [Release notes](https://github.com/BattleshipSec/helmlock/releases/tag/v0.2.0) · other ways to install below.

<!-- Demo GIF: put the file at docs/assets/demo.gif, then replace this comment with:
<p align="center"><img src="docs/assets/demo.gif" alt="helmlock demo: the security overview, then the replay of a risky session" width="900"></p>
-->

## Features

- **Flight recorder:** every agent action in one searchable timeline and replay, attributed to the agent and session, kept on your machine ([how it works](docs/overview.md)).
- **Secret read-to-send tracking:** a secret the agent read (a `.env` file, command output, a web page) and later sent over the network, to an MCP server or into a file is flagged, tracked by fingerprint, never stored ([secrets](docs/secrets.md)).
- **Causal chains:** every finding links to the moment it happened and traces back to the prompt, the outside content behind it, and whether the agent followed injected instructions.
- **Verifiable log and evidence:** a hash chain with signed checkpoints (`helmlock verify`), and signed evidence bundles with the findings and the SOC 2, OWASP Agentic Top 10 and MITRE ATLAS controls they map to ([evidence](docs/evidence-format.md)).
- **Measured detection:** rules for secret reads, destructive commands, `curl | sh`, persistence, privilege escalation, prompt injection and data leaving the machine, each regression-tested, with known misses and false positives published ([detection](docs/detection.md)).
- **SIEM-native:** OCSF events, a Sigma pack, and sinks for Splunk, Sentinel, Elastic, Datadog and syslog ([SIEM](docs/siem.md)).
- **Optional guardrails:** observe, warn, ask or block per rule or with a preset, before the tool runs ([enforcement](docs/enforcement.md)).
- **Local and private:** no account, no telemetry; a self-hosted team server is in preview ([privacy](docs/privacy.md)).

## Install

```bash
npm install -g helmlock                                   # npm
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/BattleshipSec/helmlock/releases/latest/download/helmlock-installer.sh | sh   # macOS, Linux
powershell -ExecutionPolicy Bypass -c "irm https://github.com/BattleshipSec/helmlock/releases/latest/download/helmlock-installer.ps1 | iex"   # Windows
```

npm needs install scripts enabled (pnpm 10 users: use the shell installer). A dev container and building from source: [docs/install.md](docs/install.md). To verify a download: [docs/install.md#verify-a-download](docs/install.md#verify-a-download).

## Quick start

```bash
helmlock         # import your agents' sessions, open the UI, keep recording
helmlock demo    # or try it first on synthetic sessions, without your data
```

**Optional: stop risky actions before they run** (Claude Code shown; `--agent` takes any supported agent):

```bash
helmlock policy preset developer-safe     # block key and credential reads and rm -rf outside the project; ask before curl | sh
helmlock install --agent claude-code      # put helmlock's hook in Claude Code
helmlock doctor                           # check the hook is in place
```

Ask Claude Code to `cat ~/.ssh/id_rsa` and it's stopped with: *"Reading SSH keys is restricted by your helmlock policy. Don't read SSH private keys. If you need SSH access, ask the user to run the command or to set up ssh-agent."*

## Supported agents

| Agent | Recording | Enforcement |
|---|---|---|
| Claude Code | ✓ | Supported |
| OpenAI Codex CLI | ✓ | Supported |
| Cursor | ✓ | Supported |
| Gemini CLI | ✓ | Supported |
| GitHub Copilot CLI | ✓ (from its hooks) | Supported |
| SDK agents (OpenTelemetry) | ✓ | n/a |

Details per agent: [agents](docs/agents.md), [coverage](docs/enforcement-coverage.md).

**Limits:** helmlock sees what agents report to their hooks, and it isn't a sandbox ([more](docs/privacy.md#limitations)).

## Documentation

[Install](docs/install.md) · [What it does](docs/overview.md) · [Commands](docs/cli.md) · [Enforcement](docs/enforcement.md) · [Custom rules](docs/rules.md) · [Detection quality](docs/detection.md) · [Secrets](docs/secrets.md) · [Agents](docs/agents.md) · [SIEM export](docs/siem.md) · [Team server](docs/team-server.md) · [Privacy and limits](docs/privacy.md) · [Architecture](docs/architecture.md) · [Roadmap](docs/roadmap.md) · [Changelog](CHANGELOG.md)

## Contributing

Issues and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately: [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE).
