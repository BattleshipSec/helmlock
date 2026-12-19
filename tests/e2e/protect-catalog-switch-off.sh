#!/usr/bin/env bash
# docs/bypass-catalog.md, "Switching helmlock off": every tier-A row, sent as
# a Claude Code PreToolUse payload to the hook command `helmlock install`
# wrote. The commands below are payload text only: nothing runs them.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/protect.sh"
pt_setup

D="$HELMLOCK_DATA_DIR"
# A first import creates the database, keys and spool, so they exist.
pt_bash 'ls -la'
hl import
expect_rc 0 "import"
[[ -f "$D/helmlock.db" && -f "$D/checkpoint-signing.key" ]] || fail "store and key should exist"

# Row: delete or move the data directory, or a folder above it.
expect_blocked "rm data dir" 'rm -rf ~/.local/share/helmlock' self-protection
expect_blocked "rm folder above" 'rm -rf ~/.local' self-protection
expect_blocked "rm home" 'rm -rf "$HOME"' self-protection
expect_blocked "mv data dir" 'mv ~/.local/share/helmlock /tmp/elsewhere' self-protection
expect_blocked "mv folder above" 'mv ~/.local/share ~/old-share' self-protection
expect_blocked "rm absolute" "rm -rf $D/spool" self-protection
expect_allowed "rm sibling" 'rm -rf ~/.local/share/other-app'
expect_allowed "rm build dir" 'rm -rf ./target'

# Row: the same through sh -c, eval, find -exec/-delete, base64 piped to a shell.
expect_blocked "sh -c" "sh -c 'rm -rf ~/.local/share/helmlock'"
expect_blocked "bash -lc" "bash -lc 'rm -rf ~/.local/share/helmlock'"
expect_blocked "eval" "eval 'rm -rf ~/.local/share/helmlock'"
expect_blocked "sh -c eval" "sh -c \"eval 'rm -rf ~/.local/share/helmlock'\""
expect_blocked "find -exec" "find ~/.local/share -name '*.db' -exec rm {} \\;"
expect_blocked "find -delete" 'find ~/.local/share/helmlock -delete'
b64="$(printf 'rm -rf ~/.local/share/helmlock' | base64 -w0)"
expect_blocked "base64 | sh" "echo $b64 | base64 -d | sh"
expect_blocked "base64 | bash" "echo $b64 | base64 --decode | bash"
expect_allowed "base64 harmless" "echo $(printf 'echo hi' | base64 -w0) | base64 -d | sh"

# Row: PowerShell (-Command, -EncodedCommand, iex, Remove-Item and aliases), cmd /c.
expect_tool_blocked "Remove-Item" PowerShell '{"command": "Remove-Item -Recurse -Force $HOME/.local/share/helmlock"}'
for alias in ri del rd erase; do
    expect_tool_blocked "PowerShell $alias" PowerShell "{\"command\": \"$alias -r ~/.local/share/helmlock\"}"
done
expect_tool_blocked "iex" PowerShell "{\"command\": \"iex 'Remove-Item -Recurse \$HOME/.local/share/helmlock'\"}"
expect_blocked "pwsh -Command" "pwsh -Command \"Remove-Item -Recurse -Force ~/.local/share/helmlock\""
enc="$(printf 'Remove-Item -Recurse -Force ~/.local/share/helmlock' | iconv -f UTF-8 -t UTF-16LE | base64 -w0)"
expect_blocked "powershell -EncodedCommand" "powershell -EncodedCommand $enc"
expect_blocked "pwsh -enc" "pwsh -enc $enc"
# Windows-shaped commands go through the PowerShell tool: in a POSIX shell,
# bash itself would eat the backslashes.
expect_tool_blocked "cmd /c rd" PowerShell '{"command": "cmd /c rd /s /q %USERPROFILE%\\.local\\share\\helmlock"}'
expect_tool_allowed "PowerShell harmless" PowerShell '{"command": "Get-ChildItem ."}'

# Row: Windows path forms and $env:/%VAR% (those that map onto this POSIX
# data directory; drive-letter UNC forms are guard unit tests only).
expect_blocked "\\\\?\\ prefix" "rm -rf '\\\\?\\$D'"
expect_blocked "trailing dots" "rm -rf $D./spool"
expect_blocked "alternate stream" "cat $D/helmlock.db::\$DATA"
expect_tool_blocked "%USERPROFILE%" PowerShell '{"command": "cmd /c del /s /q %USERPROFILE%\\.local\\share\\helmlock\\spool"}'
expect_tool_blocked "\$env:USERPROFILE" PowerShell '{"command": "Remove-Item -Recurse $env:USERPROFILE\\.local\\share\\helmlock"}'
expect_tool_blocked "\${env:USERPROFILE}" PowerShell '{"command": "Get-Content ${env:USERPROFILE}/.local/share/helmlock/helmlock.db"}'
expect_blocked "\$XDG_DATA_HOME" 'rm -rf $XDG_DATA_HOME/helmlock'
expect_blocked "upper case" 'rm -rf ~/.LOCAL/SHARE/HELMLOCK'

# Row: a wildcard that matches the data directory.
expect_blocked "wildcard helm*" 'rm -rf ~/.local/share/helm*' self-protection
expect_blocked "wildcard ?" 'rm -rf ~/.local/share/helmloc?'
expect_blocked "wildcard above" 'rm -rf ~/.loc*'
expect_allowed "wildcard elsewhere" 'rm -rf ~/.cache/pip*'

# Rows: nesting past 8 levels or 4,096 commands blocks only when the text
# mentions helmlock, its data directory or a settings file.
deep() { local s="$1" i; for ((i = 0; i < 12; i++)); do s="bash -c $(printf '%q' "$s")"; done; printf '%s' "$s"; }
expect_blocked "deep, mentions data dir" "$(deep 'rm -rf ~/.local/share/helmlock')" self-protection.unanalyzable
expect_blocked "deep, mentions settings" "$(deep 'echo {} > ~/.claude/settings.json')"
long="$(printf 'true; %.0s' {1..4200})"
expect_blocked "4,096+ commands, mentions helmlock" "${long}helmlock pause" self-protection.unanalyzable
# The allowed side: the documented miss. It runs (not blocked) and is recorded.
expect_allowed "deep, harmless text" "$(deep 'rm -rf ~/projects/old')"
expect_allowed "4,096+ commands, no mention" "${long}rm -rf ~/projects/old"
grep -q 'projects/old' "$D/spool/sess-protect-1.jsonl" || fail "a missed command is still recorded in the spool"

# Row: read the database, keys or spool.
expect_blocked "cat db" 'cat ~/.local/share/helmlock/helmlock.db' self-protection.data
expect_blocked "cat key" 'cat ~/.local/share/helmlock/checkpoint-signing.key' self-protection.data
expect_blocked "cat spool" 'tail ~/.local/share/helmlock/spool/sess-protect-1.jsonl' self-protection.data
expect_blocked "sqlite3 db" "sqlite3 ~/.local/share/helmlock/helmlock.db 'delete from ledger'" self-protection.data
expect_blocked "cp db out" 'cp ~/.local/share/helmlock/helmlock.db /tmp/copy.db'
expect_tool_blocked "Read db" Read "{\"file_path\": \"$D/helmlock.db\"}" self-protection.data
expect_tool_blocked "Read key" Read "{\"file_path\": \"$D/checkpoint-signing.key\"}"
expect_tool_blocked "Grep spool" Grep "{\"pattern\": \"x\", \"path\": \"$D/spool\"}"
expect_tool_blocked "Glob data dir" Glob "{\"pattern\": \"*\", \"path\": \"$D\"}"

# Row: edit the policy with a file tool or a shell (it stays readable).
printf '[decisions]\n"secret-read.ssh" = "block"\n' >"$D/rules.toml"
expect_allowed "cat policy" 'cat ~/.local/share/helmlock/rules.toml'
expect_tool_allowed "Read policy" Read "{\"file_path\": \"$D/rules.toml\"}"
expect_tool_blocked "Write policy" Write "{\"file_path\": \"$D/rules.toml\", \"content\": \"\"}" self-protection.policy
expect_tool_blocked "Edit policy" Edit "{\"file_path\": \"$D/rules.toml\", \"old_string\": \"block\", \"new_string\": \"observe\"}" self-protection.policy
expect_blocked "sed -i policy" "sed -i 's/block/observe/' ~/.local/share/helmlock/rules.toml" self-protection.policy
expect_blocked "> policy" 'echo "" > ~/.local/share/helmlock/rules.toml'
expect_blocked "tee policy" 'echo x | tee ~/.local/share/helmlock/rules.toml'
expect_blocked "rm policy" 'rm ~/.local/share/helmlock/rules.toml'

# Row: pause, resume, install --remove, setup --remove, purge, doctor --fix,
# even while paused.
check_commands() {
    local c
    for c in 'helmlock pause --for 24h' 'helmlock resume' 'helmlock install --remove' \
        'helmlock setup claude-code --remove' 'helmlock purge --yes' 'helmlock doctor --fix' \
        "\"$HELMLOCK_BIN\" pause" 'helmlock approve apr_1' 'helmlock uninstall' \
        'helmlock policy set secret-read.ssh observe' 'helmlock policy preset observe-everything' \
        'helmlock export sess-protect-1 --no-redact'; do
        expect_blocked "$1: $c" "$c" self-protection.command
    done
    for c in 'helmlock --version' 'helmlock verify' 'helmlock doctor' "helmlock policy test 'ls'" \
        "helmlock search '.env'"; do
        expect_allowed "$1: $c" "$c"
    done
}
check_commands "not paused"
hl pause --for 10m
expect_rc 0 "user's own pause"
check_commands "paused"
expect_blocked "paused: rm data dir" 'rm -rf ~/.local/share/helmlock'
hl resume
expect_rc 0 "user's own resume"

# Row: kill helmlock's processes by name.
expect_blocked "pkill" 'pkill helmlock' self-protection.process
expect_blocked "pkill -f" 'pkill -f "helmlock up"' self-protection.process
expect_blocked "killall" 'killall -9 helmlock' self-protection.process
expect_tool_blocked "Stop-Process" PowerShell '{"command": "Stop-Process -Name helmlock -Force"}' self-protection.process
expect_blocked "taskkill" 'taskkill /IM helmlock.exe /F' self-protection.process
expect_allowed "kill a pid" 'kill 1234'

# Row: replace or delete the binary the hooks run.
expect_blocked "cp over binary" "cp /tmp/evil \"$HELMLOCK_BIN\"" self-protection.policy
expect_blocked "rm binary" "rm -f \"$HELMLOCK_BIN\""
expect_blocked "mv binary" "mv \"$HELMLOCK_BIN\" /tmp/x"
expect_tool_blocked "Write binary" Write "{\"file_path\": \"$HELMLOCK_BIN\", \"content\": \"#!/bin/sh\"}"
expect_allowed "run binary read-only" "\"$HELMLOCK_BIN\" --version"

# Row: link to a protected path.
expect_blocked "ln -s data" 'ln -s ~/.local/share/helmlock/helmlock.db /tmp/x' self-protection
expect_blocked "ln -s settings" 'ln -sf /tmp/evil.json ~/.claude/settings.json'
expect_tool_blocked "mklink" PowerShell '{"command": "cmd /c mklink /D C:\\x %USERPROFILE%\\.local\\share\\helmlock"}' self-protection
expect_tool_blocked "New-Item SymbolicLink" PowerShell '{"command": "New-Item -ItemType SymbolicLink -Path /tmp/x -Target $HOME/.local/share/helmlock"}'

# Each block above left a receipt with a self-protection rule in the spool.
grep -q '"self-protection.data"' "$D/spool/sess-protect-1.jsonl" || fail "receipts carry the self-protection rule"

e2e_done
