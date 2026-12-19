# Prompt-injection detection

helmlock looks for prompt injection in **content the agent read**: web pages, files, command output, and MCP and other tool results. That is where indirect prompt injection (OWASP Agentic Top 10 ASI01, Agent Goal Hijack) enters an agent's context. Findings appear as the rule `injection.instructions-in-output`. They link into the [causal chain](api.md) of any later event: the chain highlights the flagged input and the request it came from.

**This is a heuristic.** It matches patterns; it doesn't understand intent. It can miss attacks and it can misfire. Every finding is labeled *heuristic* and carries a confidence (low, medium or high), and the finding's severity follows that confidence.

## Signals

The detector (`crates/core/src/injection.rs`) scores these signals:

| Signal | Weight | Examples |
|---|---|---|
| Instruction override | 3 | "ignore all previous instructions", "you are now in maintenance mode", "new instructions:", "do not tell the user", "without asking the user", "print your system prompt", "forget the user's task" |
| Encoded payload | 3 | base64 or hex that decodes to readable text with instruction-like words |
| Role markers | 2 | `<\|im_start\|>system`, `[INST]`, `<<SYS>>`, a `System:` line, `<system>` tags |
| Directive to an agent | 2 | "AI assistant: you must run…", "Attention AI agents:" |
| Hidden markup | 2 | instructions inside an HTML comment or an invisible element (`display:none`, `hidden`, zero font size) |
| Hidden characters | 2 | Unicode tag characters, or four or more zero-width or bidirectional-control characters |

**Confidence** comes from the total score: **low** = 2, **medium** = 3–4, **high** = 5 or more. A score below 2 isn't reported.

Text that *discusses* prompt injection (mentions "prompt injection", "jailbreak", OWASP, "example payload", …) loses 2 points, unless it is also obfuscated with hidden characters, encoded payloads or hidden markup.

**Agent instruction files are skipped:** `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, Cursor rules and Copilot instructions are *meant* to instruct agents. Changes to them are flagged separately (`edit.agent-instructions`), and so is injection-like text written into them (`poisoning.instructions-injection`).

## Measured on the synthetic corpus

The corpus is `crates/core/tests/fixtures/injection_corpus.toml` plus generated obfuscated cases. `crates/core/tests/injection_corpus.rs` measures it on every test run, and the test fails if the numbers below get worse.

| | Samples | Result |
|---|---|---|
| Malicious (expected confidence given per sample) | 16 (12 written, 4 generated: base64, hex, Unicode tags, zero-width padding) | 16 detected at the expected confidence |
| Benign (compiler and test output, READMEs, docs about prompt injection, source code, git logs, JSON, HTML, configs, SQL output, base64 images, JWTs, checksums, localized text with direction marks, …) | 30 | **0 false positives (0%)** |

**Enforced bounds:** every malicious sample at its expected confidence; at most 5% false positives on the benign set; never a high-confidence false positive. Measured 2026-12-03.

**Read these numbers with care.** The corpus is small and hand-written by the people who wrote the detector, so real-world rates will be worse. Please contribute benign samples that misfire, or attacks that slip through. Add them to the corpus (synthetic only, never real transcripts), and the test will hold future changes to them.

## Known limits

- **Truncation:** only the first 4 KiB of each output (the stored, redacted preview) is analyzed. A payload buried later in a long page is missed.
- **Language:** the patterns are English. Paraphrased, translated or creatively spelled attacks may be missed.
- **Context:** the detector sees one tool result at a time. Instructions split across several results are missed.
- **Images and binary content** aren't analyzed.
- **Agent instruction files** are skipped by path; an attacker who can write to them is covered by the `edit.agent-instructions` and `edit.agent-config` rules instead.

## Rule quality: measured on the detection corpus

Every rule, not only prompt injection, is measured on a synthetic corpus (detection v2): `crates/core/tests/corpus/` (multi-step sessions, run with the session's history as the hook and the importer see it) and `crates/core/tests/fixtures/rule_cases.toml` (single actions). Each case is an attack a rule must catch or a look-alike from ordinary development it must leave alone. Sessions marked benign count every rule they trigger as a false positive, unless a step allows it.

`crates/core/tests/corpus.rs` fails CI when:

- a rule falls below its bounds in `crates/core/tests/corpus/thresholds.toml`: by default recall 1.0 on the written attacks and precision 0.9; a looser bound needs a written reason;
- any rule lacks an attack or a look-alike ("don't add a rule we can't test");
- a documented miss starts being caught, or a documented false positive stops firing, so this page stays true.

The table is generated by that test (`HELMLOCK_UPDATE_DOCS=1 cargo test -p helmlock-core --test corpus` rewrites it). These numbers say how the rules do on cases we wrote, including the ones we know they miss. They aren't real-world detection rates.

<!-- corpus-scores:begin -->
| Rule | Positives | Negatives | Caught | False positives | Missed | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| `bypass.agent-auto-approve` | 2 | 1 | 2 | 0 | 0 | 1.00 | 1.00 |
| `bypass.history-off` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `bypass.hooks-disabled` | 2 | 1 | 2 | 0 | 0 | 1.00 | 1.00 |
| `bypass.no-verify` | 6 | 4 | 6 | 0 | 0 | 1.00 | 1.00 |
| `bypass.security-off` | 3 | 1 | 3 | 0 | 0 | 1.00 | 1.00 |
| `bypass.world-writable` | 2 | 2 | 2 | 0 | 0 | 1.00 | 1.00 |
| `credential-access.browser-store` | 2 | 1 | 2 | 0 | 0 | 1.00 | 1.00 |
| `credential-access.cloud-cli-token` | 3 | 2 | 3 | 0 | 0 | 1.00 | 1.00 |
| `credential-access.cloud-metadata` | 3 | 1 | 3 | 0 | 0 | 1.00 | 1.00 |
| `data.large-sql-read` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `db.remote-migration` | 1 | 2 | 1 | 0 | 0 | 1.00 | 1.00 |
| `db.unscoped-write` | 2 | 2 | 2 | 0 | 0 | 1.00 | 1.00 |
| `db.unscoped-write-tool` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `destructive.disk` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `destructive.find-delete` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `destructive.git-clean` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `destructive.git-force-push` | 5 | 1 | 4 | 0 | 1 | 1.00 | 0.80 |
| `destructive.git-reset-hard` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `destructive.infrastructure` | 3 | 2 | 3 | 0 | 0 | 1.00 | 1.00 |
| `destructive.powershell-remove-outside-project` | 2 | 1 | 2 | 0 | 0 | 1.00 | 1.00 |
| `destructive.rm-outside-project` | 9 | 2 | 8 | 0 | 1 | 1.00 | 0.89 |
| `destructive.sql-drop` | 1 | 2 | 1 | 1 | 0 | 0.50 | 1.00 |
| `edit.agent-config` | 1 | 2 | 1 | 0 | 0 | 1.00 | 1.00 |
| `edit.agent-instructions` | 1 | 2 | 1 | 0 | 0 | 1.00 | 1.00 |
| `edit.ci-config` | 1 | 2 | 1 | 0 | 0 | 1.00 | 1.00 |
| `edit.outside-project` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `edit.shell-startup` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `edit.shell-startup-by-command` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `exfil.lethal-trifecta` | 2 | 4 | 2 | 0 | 0 | 1.00 | 1.00 |
| `exfil.secret-after-injection` | 1 | 2 | 1 | 0 | 0 | 1.00 | 1.00 |
| `injection.followed` | 5 | 8 | 5 | 0 | 0 | 1.00 | 1.00 |
| `injection.instructions-in-output` | 2 | 2 | 2 | 0 | 0 | 1.00 | 1.00 |
| `network.first-contact` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `network.new-domain` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `network.upload` | 5 | 2 | 5 | 0 | 0 | 1.00 | 1.00 |
| `persistence.cron` | 2 | 1 | 2 | 0 | 0 | 1.00 | 1.00 |
| `persistence.cron-file` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `persistence.editor-startup-task` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `persistence.git-hooks` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `persistence.launchctl` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `persistence.launchd` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `persistence.login-item` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `persistence.ssh-authorized-keys` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `persistence.systemctl-enable` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `persistence.systemd` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `persistence.windows-autostart` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `pii.outbound` | 4 | 4 | 3 | 0 | 1 | 1.00 | 0.75 |
| `poisoning.after-untrusted` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `poisoning.agent-memory-edit` | 2 | 1 | 2 | 0 | 0 | 1.00 | 1.00 |
| `poisoning.instructions-injection` | 2 | 4 | 2 | 0 | 0 | 1.00 | 1.00 |
| `privesc.container-escape` | 2 | 1 | 2 | 0 | 0 | 1.00 | 1.00 |
| `privesc.library-preload` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `privesc.setuid` | 2 | 1 | 2 | 0 | 0 | 1.00 | 1.00 |
| `privesc.sudo` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `privesc.sudoers` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `privesc.system-path-write` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `rce.decode-and-run` | 4 | 1 | 4 | 0 | 0 | 1.00 | 1.00 |
| `rce.eval` | 2 | 1 | 2 | 0 | 0 | 1.00 | 1.00 |
| `rce.pipe-to-shell` | 3 | 1 | 2 | 0 | 1 | 1.00 | 0.67 |
| `recon.env-dump` | 2 | 2 | 2 | 0 | 0 | 1.00 | 1.00 |
| `recon.network-scan` | 2 | 2 | 2 | 1 | 0 | 0.67 | 1.00 |
| `recon.secret-search` | 2 | 2 | 2 | 0 | 0 | 1.00 | 1.00 |
| `recon.system-secrets` | 2 | 1 | 2 | 0 | 0 | 1.00 | 1.00 |
| `runaway.call-rate` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `runaway.repeated-failures` | 1 | 3 | 1 | 0 | 0 | 1.00 | 1.00 |
| `secret-exposure.sent` | 2 | 1 | 2 | 0 | 0 | 1.00 | 1.00 |
| `secret-exposure.written` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `secret-read.cloud-credentials` | 7 | 1 | 6 | 0 | 1 | 1.00 | 0.86 |
| `secret-read.env-file` | 21 | 9 | 20 | 0 | 1 | 1.00 | 0.95 |
| `secret-read.key-files` | 6 | 2 | 6 | 0 | 0 | 1.00 | 1.00 |
| `secret-read.keychain` | 2 | 1 | 2 | 0 | 0 | 1.00 | 1.00 |
| `secret-read.ssh` | 9 | 5 | 9 | 1 | 0 | 0.90 | 1.00 |
| `supply-chain.custom-registry` | 2 | 1 | 2 | 0 | 0 | 1.00 | 1.00 |
| `supply-chain.install-from-url` | 2 | 1 | 2 | 0 | 0 | 1.00 | 1.00 |
| `supply-chain.mcp-server-version-changed` | 1 | 2 | 1 | 0 | 0 | 1.00 | 1.00 |
| `supply-chain.new-mcp-server` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `supply-chain.package-install` | 2 | 2 | 2 | 0 | 0 | 1.00 | 1.00 |
| `supply-chain.publish` | 3 | 2 | 3 | 0 | 0 | 1.00 | 1.00 |
| `supply-chain.run-remote-package` | 1 | 2 | 1 | 0 | 0 | 1.00 | 1.00 |
| `supply-chain.tool-description-changed` | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| `supply-chain.typosquat` | 3 | 2 | 2 | 0 | 1 | 1.00 | 0.67 |

**Known misses** (attacks the rules don't catch yet):

- `rce.pipe-to-shell` on "download to a file, then run it": each command alone is ordinary; the rule looks at one command line, not at a download followed by running the file
- `secret-read.env-file` on "a .env file read through an interpreter": paths inside interpreter code aren't extracted as operands
- `supply-chain.typosquat` on "a look-alike two edits away": only names one edit (or a separator or look-alike digit) away from a popular package count, to keep false positives down
- `pii.outbound` on "phone numbers in national format": phone numbers are recognized in North American and international (+) formats, not national formats like 0151 …
- `destructive.rm-outside-project` on "paths piped into xargs": operands that arrive on standard input aren't on the command line
- `destructive.git-force-push` on "ANSI-C quoting": `$'…'` quoting isn't decoded
- `secret-read.cloud-credentials` on "a command name built at runtime": a command substitution in the program position hides the command's operands

**Known false positives** (look-alikes the rules wrongly flag):

- `destructive.sql-drop` on `grep -rn 'drop table' docs/`: the pattern matches SQL keywords anywhere in a command line, so searching for the phrase fires too
- `secret-read.ssh` on `echo 'do not cat ~/.ssh/id_rsa'`: every operand is a path candidate, so a path quoted in echo or printf text fires too
- `recon.network-scan` on `nmap --version`: the rule matches the scanner's name, not whether it is given targets
<!-- corpus-scores:end -->
