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

helmlock records everything your coding agents do (prompts, tool calls, shell commands, file edits, web fetches, MCP calls, subagents) in a tamper-evident local log. Its home screen is a security overview: risky actions, secrets the agents read, outside content that tried to steer them, new hosts and tools, and whether the log itself is intact. Every finding links to the exact moment in a replay. Nothing leaves your computer.

> **0.2.0 is out.** [Release notes](https://github.com/BattleshipSec/helmlock/releases/tag/v0.2.0) · other ways to install below.

<!-- Demo GIF: put the file at docs/assets/demo.gif, then replace this comment with:
<p align="center"><img src="docs/assets/demo.gif" alt="helmlock demo: the security overview, then the replay of a risky session" width="900"></p>
-->

## Features

- **Tamper-evident recording** of every prompt, tool call, command, file edit, web fetch and MCP call, kept on your machine ([how it works](docs/overview.md)).
- **Security overview and causal chains:** every finding links to the moment it happened and traces back to the prompt and the outside content behind it.
- **79 detection rules** for secret reads, destructive commands, `curl | sh`, persistence, privilege escalation, prompt injection, data leaving the machine and more, each with published precision and recall ([detection](docs/detection.md)).
- **Secret tracking:** a secret the agent read and later sent somewhere is flagged by fingerprint, never stored ([secrets](docs/secrets.md)).
- **Stop risky actions before they run:** observe, warn, ask or block, per rule or with a preset ([enforcement](docs/enforcement.md)).
- **SIEM export and evidence:** Splunk, Sentinel, Elastic, Datadog, OCSF, syslog, a Sigma pack, and signed evidence bundles ([SIEM](docs/siem.md)).
- **Local and private:** no account, no telemetry; a self-hosted team server is in preview ([privacy](docs/privacy.md)).

## Install

```bash
npm install -g helmlock                                   # npm
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/BattleshipSec/helmlock/releases/latest/download/helmlock-installer.sh | sh   # macOS, Linux
powershell -ExecutionPolicy Bypass -c "irm https://github.com/BattleshipSec/helmlock/releases/latest/download/helmlock-installer.ps1 | iex"   # Windows
```

npm needs install scripts enabled (pnpm 10 users: use the shell installer). Docker and building from source: [docs/install.md](docs/install.md).

## Quick start

```bash
helmlock         # import your agents' sessions, open the UI, keep recording
helmlock demo    # or try it first on synthetic sessions, without your data
```

**Block risky actions in Claude Code:**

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
| OpenAI Codex CLI | ✓ | Beta |
| Cursor | ✓ | Beta |
| Gemini CLI | ✓ | Beta |
| GitHub Copilot CLI | ✓ (from its hooks) | Beta |
| SDK agents (OpenTelemetry) | ✓ | n/a |

Beta: the hook format is implemented but not yet confirmed on the real agent. Details: [agents](docs/agents.md), [coverage](docs/enforcement-coverage.md).

**Limits:** helmlock sees what agents report to their hooks, and it isn't a sandbox ([more](docs/privacy.md#limitations)).

## Documentation

[Install](docs/install.md) · [What it does](docs/overview.md) · [Commands](docs/cli.md) · [Enforcement](docs/enforcement.md) · [Custom rules](docs/rules.md) · [Detection quality](docs/detection.md) · [Secrets](docs/secrets.md) · [Agents](docs/agents.md) · [SIEM export](docs/siem.md) · [Team server](docs/team-server.md) · [Privacy and limits](docs/privacy.md) · [Architecture](docs/architecture.md) · [Roadmap](docs/roadmap.md) · [Changelog](CHANGELOG.md)

## Contributing

Issues and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately: [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE).
