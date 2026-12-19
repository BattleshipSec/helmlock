# What helmlock does

The [README](../README.md) has the short version. This page has the details.

## What it does

- **Secret exposure tracking:** a secret the agent read (a `.env` file, command output, a web page) and later sent over the network, to an MCP server or into a file is flagged, tracked by fingerprint, never by value ([docs/secrets.md](secrets.md)).
- **Causal chain:** from any risky event, trace back to the prompt, the outside content the agent read (possible injection highlighted, with the web page or file it came from) and the reasoning before it.
- **Security overview** (the home screen): one plain-language status line, counts by severity, the top findings, first contact with new domains and MCP servers, and a live check of the log's integrity. Every number links to the matching findings, and every finding to the exact moment in the session.
- **Highlights risky actions, and can stop them before they run** if you choose: in Claude Code, and in beta in Codex CLI, Cursor, Gemini CLI and Copilot CLI (every rule observes by default; [docs/enforcement.md](enforcement.md)). It covers secret reads, `rm -rf` outside the project, `curl | sh`, force pushes, package installs and publishes, CI and shell-startup edits, large database reads, prompt injection in tool output, persistence (cron, launch agents, services, git hooks), privilege escalation, browser and cloud credential access, reconnaissance, switching off security checks, database writes without WHERE, look-alike packages, the lethal trifecta (private data and untrusted content read, then data sent out), poisoned agent instructions, runaway loops and personal data sent out. Each rule's precision and recall on a synthetic corpus are published in [docs/detection.md](detection.md). Each finding says what matched and which **SOC 2 and OWASP Agentic Top 10 controls** it is evidence for ([docs/controls.md](controls.md)).
- **Makes tampering evident:** a hash chain with signed checkpoints, checked by `helmlock verify` and on the overview.
- **Replays sessions:** tool calls with their results, shell output and exit codes, inline diffs, nested subagents, and a filter for actions, reasoning and inputs. Keyboard: `j`/`k`, `g`/`G`, `n`/`N`, Ctrl/Cmd+K.
- **Imports sessions from Claude Code, OpenAI Codex CLI, Gemini CLI and Cursor** (macOS, Linux, Windows), past and live, and keeps history after an agent deletes old transcripts, and replays Copilot CLI sessions from its hooks.
- **Tool and MCP inventory:** every server and tool the agents used; a tool whose description changes after first use is flagged ([docs/inventory.md](inventory.md)).
- **Findings, search, files and live updates.** Findings are filterable by severity, rule, control and time window, with plain-language advice on each; the files view shows which files were linked to findings. Events carry OpenTelemetry-compatible trace and span ids.
- **Export:** a self-contained offline HTML file, Markdown or JSON, redacted by default.
- **Redacts secrets** in everything it shows: about 90 kinds of credentials (cloud, AI, payment, code hosting, CI and registries, chat, databases, private keys, JWTs), plus high-entropy values assigned to credential-like names, each with a measured test set ([docs/secrets.md](secrets.md)).

## How is this different?

| If you want… | Use… | helmlock instead… |
|---|---|---|
| To browse sessions, usage and cost | Local session viewers (claude-view, Agentlytics, AgentsView, ccsight, …) | Leads with security: findings, secrets, injection, new tools, and a log you can verify. Usage numbers are a side note. |
| To improve agents: traces, evals, prompt iteration | Observability and eval platforms (Phoenix, Langfuse, LangSmith, …) | Doesn't evaluate quality. It proves what an agent *did* on your machine, flags what matters for security, and explains why, with evidence mapped to SOC 2 and OWASP controls. |

Tools that guard coding agents tend to do one part of the job: block risky commands in a hook, keep credentials away from the agent, or log activity. helmlock does these together:

| | helmlock |
|---|---|
| Local-first recording | Every prompt, tool call, result and subagent, in a local database; no account, no telemetry. |
| Blocking before execution | Policy decides in the agent's pre-tool hook: observe, warn, guide, ask or block ([enforcement](enforcement.md)). Claude Code supported; four more agents in beta. |
| Causal chain | From any finding back to the prompt, the outside content read before it, and the reasoning. |
| Secret tracking | A secret seen in one place and sent somewhere else is flagged, tracked by fingerprint, never stored ([secrets](secrets.md)). |
| Tamper-evident log | Hash chain with signed checkpoints; `helmlock verify` ([event schema](event-schema.md)). |
| SIEM export | OCSF, Splunk, Sentinel, Elastic, Datadog, syslog/CEF, plus a tested Sigma pack ([SIEM](siem.md)). |

## What it is and isn't

- **It is** a security and audit record of what your coding agents did: what ran, what was read and changed, what looks risky and why, kept locally and verifiable.
- **It isn't** a usage or cost dashboard, an observability or eval tool for improving agents, or a sandbox: it records and flags, and it only warns, asks or blocks for the rules you switch on.
- **It isn't** a compliance verdict: findings are evidence that may be relevant to SOC 2 or OWASP controls; an auditor decides compliance.
- **It isn't** a cloud service: the local app needs no account, sends no telemetry, and nothing leaves your machine. The optional team server runs on your own infrastructure.

