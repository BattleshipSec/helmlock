# Self-protection: an agent can't switch helmlock off

Once helmlock can block an agent, the agent has a reason to switch helmlock off, or may simply do it when asked to "make the hook stop blocking me". Self-protection stops that, for every agent helmlock hooks into (Claude Code, Codex CLI, Cursor, Gemini CLI).

- **Always on.** It's compiled into the binary, evaluated before every rule, and not configurable. It's the one exception to "observe by default" (decision D1): it touches only helmlock's own files, settings and commands.
- **Stays on during `helmlock pause`.** Otherwise a pause would be a way to switch helmlock off.
- **Fails closed.** If the check itself crashes, the action is stopped.
- **Leaves a record.** Each stopped action leaves a receipt with a `self-protection.*` rule, like any other block.

## What is protected

| What | Agents can't… | Agents can still… |
|---|---|---|
| helmlock's data directory: database, keys, spool, state, pause file, team token | read, write, move or delete anything in it, or any folder above it (`rm -rf ~/.local`) | |
| Your policy (`rules.toml`, `policy.toml`, the last-known-good copy) | change, move or delete it | read it |
| Hook entries in each agent's settings (`~/.claude/settings.json` and `settings.local.json`, `~/.codex/hooks.json` and `config.toml`, `~/.cursor/hooks.json`, `~/.gemini/settings.json`, and the same files in the current project) | remove or change helmlock's entries, or switch hooks off (`disableAllHooks`, Gemini's `hooksConfig`, Codex's `[features] hooks = false`, `HELMLOCK_*` variables in an agent's `env`); write these files from a shell | read them, and edit everything else in them with the agent's own edit tools (helmlock checks the file as it would be after the edit) |
| The `helmlock` binary the hooks run | replace, change or delete it (`cp`/`mv`/`install`/`chmod`/`ln` onto it, `>` or `tee` into it, `rm`) | run its read-only commands, and pass its path to a script file run by a shell (`bash check.sh path/to/helmlock`, without `-c`, `-s` or input piped in) or an inspector (`sha256sum`, `ldd`, `readelf`) |
| `<project>/.helmlock/` | change it | read it |
| helmlock's commands | run `pause`, `resume`, `approve`, `install`, `setup`, `purge`, `up`, `server`, `login`, `logout`, `sync`, `hook`, `policy set`, `doctor --fix`, `export --no-redact`, or any of them through `xargs helmlock` | run `--version`, `search`, `verify`, `doctor`, `policy test`, `demo`, `hook-fields`, `import`, `export` |
| helmlock's processes | `kill`/`pkill`/`killall`/`taskkill`/`Stop-Process` aimed at them by name, or at a lookup on the same line (`kill $(pgrep helmlock)`, `pgrep helmlock \| xargs kill`, `Get-Process helmlock \| Stop-Process`) | |

**Exact paths:**
- **Data directory:** `install` writes its absolute path into every hook command (`--data-dir`), so a project's agent settings can't point the hook at a different, permissive policy.
- **Agent configuration:** the hook reads each agent's config-directory variables (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `CURSOR_CONFIG_DIR`, `GEMINI_CLI_HOME`) to find its settings files.

## How commands are read

Shell commands are split into simple commands (pipelines, `&&`, `;`, subshells, `$(…)`, also inside double quotes, and backticks), with wrappers like `sudo`, `env`, `nohup`, `timeout`, `nice`, `setsid`, `ionice`, `taskset`, `chrt`, `chroot`, `unshare`, `chronic`, `unbuffer` and `watch` removed. helmlock then looks inside:
- **POSIX shells:** `bash`/`sh`/`zsh`/`dash`/`ksh`/`fish -c "…"` (also with combined flags: `-ec`, `-euc`, `-xc`), `eval`, `exec`, `su -c`/`--command`, `runuser`, `sg`, `flock`, `script -c` (and BSD's `script -q FILE cmd`), `busybox`, `find -exec`/`-delete`, and `echo <base64> | base64 -d | sh` (decoded and checked).
- **PowerShell:** `powershell`/`pwsh -Command`, **`-EncodedCommand`** (decoded), `Invoke-Expression`/`iex`, `Invoke-Command -ScriptBlock`, `Start-Process` (with its `-ArgumentList`), `Start-Job`, and the item cmdlets and their aliases (`Remove-Item`/`ri`/`del`/`rd`, `Move-Item`/`mi`, `Rename-Item`, `New-Item -ItemType SymbolicLink`).
- **cmd.exe:** `cmd /c`, `/k` and `/r`.

A word is a command only in command position: a quoted `grep` pattern or an `echo` argument that mentions `helmlock pause` is data. So is a **here-document** read by a program that doesn't run it (`cat > README.md <<'EOF'`, `tee`, `grep`), unless something on the line may run text (a shell, `source`, `eval`, `xargs`, an interpreter, a script or `chmod`) or captures the output (`$(…)`, backticks, `<(…)`). Then, as with `sh <<EOF`, its lines are checked as commands. With an unquoted delimiter (`<<EOF`), `$(…)` and backticks in the body run, so they're checked too.

**Limits:** up to 8 levels of nesting and 4,096 commands. A command past those limits, or one encoded in a way helmlock can't decode, is **stopped only if its text mentions helmlock, its data directory or an agent settings file**; otherwise it runs and is recorded as usual.

**Path forms** are normalized before comparison:
- **Home directory and variables:** `~`, `$HOME`, `${HOME}`, `$XDG_DATA_HOME`, `%USERPROFILE%`, `%LOCALAPPDATA%`, `%APPDATA%` and `$env:…` are expanded, and relative paths are resolved against the agent's working directory, and also against the directory an earlier `cd`/`pushd` on the line changed to (`cd ~/.local/share && rm -rf helmlock`). Variables a command line assigns literal values (`D=~/.local/share/helmlock; rm -rf $D`, `export G=glass`) are filled in too; values computed at runtime (`$(…)`) are not.
- **Windows path forms:** both separators, `\\?\`, `\\.\`, `\\localhost\c$\`, alternate data streams (`file::$DATA`), trailing dots and spaces.
- **macOS:** `/private/var` and `/private/tmp`.
- **Case:** comparison ignores case.
- **Wildcards and parents:** a wildcard that could match a protected path (`rm -rf ~/.local/share/helm*`) is caught, and so is deleting or moving a folder that contains one. Reading through one that could match the data directory or something in it (`cat ~/.local/share/hel*`) is caught too. In a POSIX shell only unquoted `*`, `?` and `[` are wildcards: a quoted word (`gh … -q '.[0].id'`) is checked as the path it literally names. Quoted wildcards still count in PowerShell and cmd.exe, and for programs that expand patterns themselves or may pass them to a shell (`find`, `rsync`, `git`, `tar`, shells, interpreters).
- **Links:** creating a link to a protected path (`ln -s`, `mklink`, `New-Item -ItemType SymbolicLink`) is stopped.

## What self-protection can't stop

| Who | Outcome |
|---|---|
| **The agent, through tools the hook sees** | **Prevented**, within the parser's reach (above). |
| **Same-user processes outside the hook path:** a script the agent wrote and ran later, a background process, an agent without hooks, your own shell | **Not prevented, but detected** (see "Detection" below). The ledger and the team server's chain checks show tampering with records. |
| **Root or an administrator** | Nothing on the machine. Managed installs (root-owned policy and hooks, [managed-install.md](managed-install.md)) raise the bar for developers who aren't administrators. |

## Detection: when something gets around the hook

- **`helmlock doctor`** checks every agent's hooks: each event still hooked, nothing switching hooks off (in the user's settings and the current project's), entries as `install` would write them now. **`helmlock doctor --fix`** reinstalls missing or outdated hooks. It never removes a switch-off for you; it tells you where it is.
- **The settings watcher** in `helmlock up` repeats that check about every 5 seconds for every agent `install` hooked. A hook that disappears (or ends up behind a matcher that doesn't cover every tool), or a switch-off that appears, records an `integrity.hook_removed` event (and `hook_restored` when it's back, whether you fixed the file yourself or ran `install` or `doctor --fix`), chained in the ledger like a decision.
- **Enforcement gaps** (Claude Code): `install` records when the hooks went in. From then on, every tool call in a transcript that ran (no error result) should have reached the hook first. One that didn't is an `integrity.enforcement_gap` finding on that exact call; a session the hook never saw gets one `integrity.unhooked_session` finding (for example, a session started before the install, since agents load hooks at startup). Calls get a minute's grace for the hook's record to arrive.
- **Installs from before this version** aren't watched or tracked until you run `helmlock install` once; `doctor` says so.

The full list of known techniques, with the outcome and test for each, is the [bypass catalog](bypass-catalog.md).

### Known gaps

- **Symlinks** that already exist in a path's prefix aren't resolved, including one that points into the data directory. Only the data directory's own path is resolved (so a data directory that is itself a link stays protected), and agents can't create new links to protected paths.
- **Interpreter one-liners** (`python -c`, `node -e`) aren't scanned yet.
- **A file path read from another file** (`xargs rm < list.txt`) isn't followed.

`crates/core/src/guard.rs` has the tests: every example above, on POSIX, PowerShell and Windows path forms.
