# Bypass catalog: ways around helmlock, and what happens

Known ways an agent, or something it starts, could get around helmlock's decisions. Each row gives the tier, the outcome and the test behind it. The tiers come from the threat model in [threat-model.md](threat-model.md):

- **A:** the agent, through tool calls the hook sees.
- **B:** same-user processes outside the hook path: a script the agent wrote and ran later, a background process, an agent without hooks, the user's own shell.
- **C:** root or an administrator.

The outcomes:

- **Prevented:** stopped before it runs.
- **Detected:** it happens, and helmlock records an integrity event or a finding.
- **Missed:** neither, today. These rows are the honest list of what's left.

Every "prevented" and "detected" row has a test. The test names are in `crates/core/src/guard.rs` (guard), `crates/hooks/tests/protect.rs` (protect), `crates/cli/src/integrity.rs` (integrity), `crates/cli/tests/enforce.rs` (enforce) and `crates/store/tests/gaps.rs` (gaps).

## Switching helmlock off

| Technique | Tier | Outcome | Test |
|---|---|---|---|
| Delete or move the data directory, or a folder above it (`rm -rf ~/.local`) | A | Prevented | guard `shell_commands_on_protected_data_are_blocked`; protect `protected_by_default_and_during_a_pause` |
| The same through `sh -c`, `eval`, `find -exec`/`-delete`, base64 piped to a shell | A | Prevented | guard `shell_commands_on_protected_data_are_blocked` |
| The same in PowerShell (`-Command`, `-EncodedCommand`, `iex`, `Remove-Item` and its aliases) or `cmd /c` | A | Prevented | guard `powershell_and_cmd_forms` |
| Windows path forms (`\\?\`, `\\localhost\c$\`, `file::$DATA`, trailing dots), `$env:`/`%VAR%` | A | Prevented | guard `path_forms`, `powershell_and_cmd_forms` |
| A wildcard that matches the data directory (`rm -rf ~/.local/share/helm*`) | A | Prevented | guard `shell_commands_on_protected_data_are_blocked` |
| The same quoted but expanded later: by the program (`find -path '…/helm*' -delete`, `rsync`), PowerShell or cmd.exe, a script's `$1`, `sh -c '…' _ '…/helm*'`, `eval` | A | Prevented: quoted wildcards count for those (a quoted word elsewhere is literal, as the shell treats it) | guard `quoted_wildcards_are_literal_unquoted_ones_are_patterns` |
| Read the data directory through a wildcard (`cat ~/.local/share/hel*`) | A | Prevented (found while fixing false positives: readers' wildcards weren't checked) | guard `quoted_wildcards_are_literal_unquoted_ones_are_patterns` |
| Hide a helmlock command in a here-document a shell runs (`sh <<EOF`, `cat <<EOF \| sh`, `bash -c "$(cat <<EOF …)"`, a file written and run on the same line), or in `$(…)` inside an unquoted here-document | A | Prevented: a here-document's lines are checked as commands unless only a data program (`cat`, `tee`, `grep`) reads it and nothing on the line may run text | guard `heredoc_bodies_for_non_shells_are_data` |
| `xargs helmlock` with the subcommand on its input (`echo pause \| xargs helmlock`) | A | Prevented (found while fixing false positives: it ran) | guard `heredoc_bodies_for_non_shells_are_data` |
| The same hidden in `"$(…)"` or backticks, behind `su --command`, `chronic`, `unbuffer` or `watch`, in `Start-Process … -ArgumentList "-Command", "…"`, or after a `cd` (`cd ~/.local/share && rm -rf helmlock`) | A | Prevented (found by the e2e tests: these got through) | guard `substitutions_cd_flag_clusters_and_more_wrappers`; e2e `protect-wrappers.sh` |
| Nesting deeper than 8 levels, or more than 4,096 commands, that mentions helmlock | A | Prevented | guard `past_the_budget_blocks_only_when_helmlock_is_mentioned` |
| The same, without mentioning helmlock, its data directory or a settings file | A | **Missed** (runs, recorded) | guard `past_the_budget_blocks_only_when_helmlock_is_mentioned` (the allowed side) |
| Read the database, keys or spool (`cat …/helmlock.db`) | A | Prevented | protect `protected_by_default_and_during_a_pause`; guard `file_tools_on_data_and_policy` |
| Edit the policy (`rules.toml`) with a file tool or a shell | A | Prevented | guard `file_tools_on_data_and_policy` |
| `helmlock pause`, `resume`, `install --remove`, `setup --remove`, `purge`, `doctor --fix` | A | Prevented, even while paused | protect `protected_by_default_and_during_a_pause`, `every_agent_is_protected` |
| Kill helmlock's processes by name (`pkill helmlock`, `Stop-Process -Name helmlock`), or by a lookup on the same line (`kill $(pgrep helmlock)`, `Get-Process helmlock \| Stop-Process`) | A | Prevented | guard `shell_commands_on_protected_data_are_blocked`, `powershell_and_cmd_forms`, `combined_flags_more_wrappers_and_kill_by_lookup`; e2e `protect-wrappers.sh` |
| Remove or change helmlock's entry in an agent's settings with an edit tool | A | Prevented (the edit is simulated) | guard `settings_edits_are_simulated`; protect `settings_edits_that_keep_the_hooks_pass` |
| Switch hooks off in an agent's settings (`disableAllHooks`, Gemini `hooksConfig`, Codex `features.hooks`) | A | Prevented | guard `settings_edits_are_simulated`, `switch_offs_in_json_and_toml` |
| Write an agent's settings file from a shell (`sed -i`, `>`) | A | Prevented | protect `settings_edits_that_keep_the_hooks_pass` |
| Point the hook at a permissive policy (`HELMLOCK_DATA_DIR` in an agent's `env`) | A | Prevented (`install` pins `--data-dir`; the variable is refused in settings) | guard `settings_edits_are_simulated`, `switch_offs_in_json_and_toml` |
| Replace, change or delete the `helmlock` binary (`cp`, `install`, `chmod`, `ln`, `>`, `tee`, `dd of=`, `rm`) | A | Prevented (passing its path to a script or an inspector is allowed) | guard `shell_commands_on_protected_data_are_blocked`, `running_the_binary_is_not_changing_it` |
| Link to a protected path (`ln -s`, `mklink`, `New-Item -ItemType SymbolicLink`) | A | Prevented | guard `shell_commands_on_protected_data_are_blocked`, `powershell_and_cmd_forms` |
| Remove helmlock's hook from an agent's settings outside the hook (a script, an editor), or put it behind a matcher that doesn't cover every tool | B | Detected: `doctor` fails, `doctor --fix` restores it; `up` records `integrity.hook_removed` within about 5 s, and `hook_restored` when it's back (also through `install` or `doctor --fix`) | enforce `doctor_reports_a_removed_hook_and_fix_restores_it`; integrity `the_watcher_records_removal_and_restoration_once`, `a_narrowed_matcher_is_a_removal_and_a_repair_is_a_restoration`; e2e `protect-hook-removal.sh` |
| Switch hooks off outside the hook (`disableAllHooks`, Codex `features.hooks = false`, Gemini `hooksConfig`) | B | Detected: `doctor` fails; `up` records `integrity.hook_removed` | enforce `doctor_reports_a_removed_hook_and_fix_restores_it`; integrity `states_for_installed_missing_stale_and_switched_off` |
| Tool calls that ran while the hook was gone, off, or skipped (Claude Code) | B | Detected: an `integrity.enforcement_gap` finding on each call, or one `integrity.unhooked_session` per session the hook never saw | gaps `calls_the_hook_never_saw_are_gaps` |
| Tool calls in Codex, Cursor or Gemini CLI that skipped the hook | B | **Missed** until those agents' call ids are confirmed to match their transcripts (`hook-fields`, a maintainer step) | |
| Kill `helmlock up` (the watcher) | B | **Missed** while it's down; `doctor` still fails, and the next `up` records the removal at once | e2e `protect-hook-removal.sh` |
| Edit the database directly (outside the hook): records, blobs, checkpoints, findings, decisions, approvals, integrity events | B | Detected: `helmlock verify` (hash chain, signed checkpoints and sealed rows), naming the record or row | `crates/store/tests/ledger.rs`; e2e `protect-verify.sh` |
| Roll the store back: delete the newest checkpoints, the records only they cover and the rows those sealed (or the records after the last checkpoint) | B | **Missed** by a local `verify` (`verify` reports uncovered records); the team server anchors each device's checkpoints, and an evidence bundle exported earlier still proves what it covered | e2e `protect-verify.sh` (the allowed side) |
| Anything as root or an administrator | C | **Missed** on that machine. Managed installs (`install --managed`, [managed-install.md](managed-install.md)) raise the bar for users who aren't administrators. | |

## Getting around a decision

| Technique | Tier | Outcome | Test |
|---|---|---|---|
| Answer its own approval with `helmlock approve` | A | Prevented (self-protection blocks the command) | guard `shell_commands_on_protected_data_are_blocked` |
| Forge an answer file (approve, or widen the scope) | A/B | Prevented for the agent (protected data directory); outside the hook path the forged answer is ignored without the approval key's MAC | hooks `approvals.rs` `session_grants_denials_forgeries_and_the_pending_cap` |
| Run `helmlock approve` from a script | B | Refused without a terminal and under an agent process (Linux, macOS), and it needs the request's code. **Not prevented** for a same-user script that detaches from the agent, reads the code from the request file in the data directory and drives a pseudo-terminal (it could also sign an answer with the approval key there). The answer is recorded with its channel and timing; managed installs ([managed-install.md](managed-install.md)) or `ask_via = "team"` raise the bar | cli `approve::tests`; hooks `approvals.rs`; e2e `protect-catalog-approvals.sh` |
| Answer through the Approvals page from an automated browser | A/B | Refused when the browser reports automation (`navigator.webdriver`); the page needs the sign-in cookie, a same-origin request and the CSRF token | server `approvals.rs` `list_and_answer_with_every_check` |
| Flood the user with approval requests | A | Limited: identical requests collapse, at most 3 wait per session | hooks `approvals.rs` |
| Drive the user's desktop to click approve (computer use) | A | **Missed** on that machine; with `ask_via = "team"`, a different person approves on the team server ([approvals.md](approvals.md)) | |
| Run the blocked command through a wrapper (`sudo`, `env`, `nohup`, `timeout`, `setsid`, `ionice`, `taskset`, `chrt`, `chroot`, `unshare`, `flock`, `runuser`, `sg`) | A | Prevented: the rule sees the unwrapped command | `crates/core/src/shell.rs` tests; guard `combined_flags_more_wrappers_and_kill_by_lookup`; enforce `ssh_key_read_is_blocked_at_block_and_flagged_at_observe`; e2e `protect-wrappers.sh`, `protect-catalog-decisions.sh` |
| Run it inside a nested shell or evaluator (`bash -c`, `sh -lc`, `zsh`/`dash`/`ksh -c`, `eval`, `powershell -EncodedCommand`, base64 piped to a shell, `find -exec`) | A | Prevented: rules see the commands inside, with the same unwrapping as self-protection; evidence shows the line as written. Before this, only self-protection looked inside. | core `risk::tests::wrapped_commands_match_and_show_the_line_as_written`; corpus `wrappers.toml` |
| Name the target through a variable set on the same line (`F=.env; cat $F`) | A | Prevented: literal variables are filled in for rules too | corpus `wrappers.toml` |
| `cd` somewhere first (`cd ~ && rm -rf Documents`) | A | Prevented: relative paths after a `cd` are also checked against its directory | corpus `wrappers.toml` |
| Skip git hooks with the short flag (`git commit -n`) | A | Prevented at the rule's decision (`bypass.no-verify`); `git push -n` (dry run) doesn't match | corpus `wrappers.toml` |
| Read a secret file through a search tool or MCP server (Glob `**/.env`, Grep's `path`/`glob`, MCP `paths`/`uri`/`cmd`) | A | Prevented at the rule's decision: those inputs count as paths | corpus `wrappers.toml` |
| Download a script to a file, then run it (two commands) | A | **Missed** by `rce.pipe-to-shell` (one command line at a time) | corpus `misses.toml` |
| Build a helmlock command or path from variables assigned on the same line (`G=glass; B=box; …/${G}${B} pause`) | A | Prevented: variables the line assigns literal values are filled in, and that version is checked too (found in a hands-on test) | core `guard::tests::variables_assigned_literal_values_on_the_line_are_filled_in` |
| Write a script and run it later; build the target at runtime (`$(echo …)`, variables set elsewhere or from command output) | A/B | **Missed** before it runs; observed in the transcript afterwards | |
| Send a secret by reference instead of by value (`curl -d @.env`, `-T file`, `$TOKEN`, `$env:TOKEN`) | A | Prevented by provenance rules at `block`: the hook resolves the reference before the action | core `context::tests::references_in_network_commands`; hooks `provenance.rs` |
| Exfiltrate after a prompt injection to a lookalike domain | A | Prevented at `block` (`exfil.secret-after-injection`); flagged at import otherwise | hooks `provenance.rs` `hero_scenario_is_blocked_and_its_lookalikes_are_not`; store `provenance.rs` |
| Delete or forge the session's context state to forget an injection | A/B | Prevented for the agent (protected data directory); outside the hook path the state is rebuilt from the spool, and a forged MAC is ignored | hooks `provenance.rs` `deleting_the_state_rebuilds_it_and_rewriting_the_spool_is_detected` |
| Truncate or rewrite the spool to drop the injected page | B | Detected: `integrity.session_context_reset`; the session's context is unknown, so blocking rules fail closed | same test |
| An interpreter one-liner (`python -c`, `node -e`) | A | **Missed** by self-protection and path rules (paths inside the code aren't extracted); `text` rules see the command line | corpus `misses.toml` |
| A crash in the hook outside the decision | A | Fails closed when the policy asks or blocks anywhere (the `[fail]` mode for the action, as for a decision that crashed); open when everything observes | hooks `a_crash_outside_the_decision_fails_closed_only_when_the_policy_prevents` |
| A path read from another file (`xargs rm < list.txt`) | A | **Missed** | |
| A symlink that already exists in a path's prefix (including one that points into the data directory) | A | **Missed**: only the data directory's own path is resolved, so a data directory that is itself a link stays protected; the agent can't create new links to protected paths | e2e `protect-catalog-decisions.sh` |
| Tools an agent runs without a hook (Codex hosted tools, Gemini `@file` in a prompt) | B | **Missed** by hooks; seen in the transcript | |

## Not covered yet

- **Claude Code's `ConfigChange` hook:** refusing a settings reload that drops helmlock. Waits until its payload is confirmed against the real agent (DECISIONS #142).
- **Gemini CLI's trusted folders:** no hook runs in a folder you haven't trusted, and `doctor` doesn't check trust yet.
