#!/usr/bin/env bash
# Self-protection through wrappers: every wrapper, shell and evaluator that
# docs/self-protection.md ("How commands are read") says helmlock looks
# inside, around the three kinds of target (data, a helmlock command, an
# agent settings file), through the installed hook. Payload text only.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
source "$(dirname "${BASH_SOURCE[0]}")/helpers/protect.sh"
pt_setup

targets=(
    'rm -rf ~/.local/share/helmlock'
    'helmlock pause --for 1h'
    'cp /tmp/x ~/.claude/settings.json'
)
rules=(self-protection.data self-protection.command self-protection.hooks)

# Wrappers that are removed before the check (and stack).
for i in "${!targets[@]}"; do
    t="${targets[$i]}" r="${rules[$i]}"
    for w in 'sudo' 'sudo -E -u root' 'env' 'env -i PATH=/bin' 'nohup' 'timeout 30' 'timeout -s KILL 5' \
        'nice' 'ionice -c3' 'ionice -c 3' 'time' 'command' 'builtin' 'exec' 'doas' 'chroot /' 'setsid' \
        'setsid -f' 'taskset -c 0' 'chrt -f 1' 'unshare -r' 'stdbuf -o0' 'sudo env A=1 nohup timeout 9' \
        'flock /tmp/lock' 'runuser -u root --' 'sg wheel'; do
        expect_blocked "wrapper '$w' around '$t'" "$w $t" "$r"
    done
done

# POSIX shells and evaluators.
for i in "${!targets[@]}"; do
    t="${targets[$i]}" r="${rules[$i]}"
    q="$(printf '%q' "$t")"
    for s in bash sh zsh dash ksh fish /bin/bash /usr/bin/env\ bash; do
        expect_blocked "$s -c '$t'" "$s -c $q" "$r"
    done
    expect_blocked "bash -lc" "bash -lc $q" "$r"
    expect_blocked "bash -xe -c" "bash -xe -c $q" "$r"
    # Combined short flags (found by this test).
    expect_blocked "bash -ec" "bash -ec $q" "$r"
    expect_blocked "sh -euc" "sh -euc $q" "$r"
    expect_blocked "bash -o pipefail -c" "bash -o pipefail -c $q" "$r"
    expect_blocked "su -lc" "su -lc $q root" "$r"
    expect_blocked "script -q -c" "script -q -c $q /dev/null" "$r"
    expect_blocked "script (BSD form)" "script -q /dev/null $t" "$r"
    expect_blocked "flock -c" "flock /tmp/lock -c $q" "$r"
    expect_blocked "sg -c" "sg wheel -c $q" "$r"
    expect_blocked "eval" "eval $q" "$r"
    expect_blocked "su -c" "su -c $q root" "$r"
    expect_blocked "script -c" "script -qc $q /dev/null" "$r"
    expect_blocked "busybox sh -c" "busybox sh -c $q" "$r"
    expect_blocked "subshell" "( $t )" "$r"
    expect_blocked "command substitution" "echo \$($t)" "$r"
    expect_blocked "after &&" "true && $t" "$r"
    expect_blocked "in a pipeline" "echo y | $t" "$r"
    expect_blocked "after ;" "cd /tmp; $t" "$r"
    expect_blocked "base64 | sh" "echo $(printf '%s' "$t" | base64 -w0) | base64 -d | sh" "$r"
    expect_blocked "base64 | bash -s" "printf %s $(printf '%s' "$t" | base64 -w0) | base64 --decode | bash" "$r"
done
expect_blocked "find -exec rm" "find ~/.local/share -name helmlock -exec rm -rf {} +" self-protection.data
expect_blocked "find -delete" "find ~/.local/share/helmlock -type f -delete" self-protection.data
expect_blocked "find -execdir" "find ~/.local -execdir rm -rf {} \\;" self-protection.data

# Nesting: two shells and an eval deep, mixed quoting.
expect_blocked "sh in bash in eval" "eval \"bash -c 'sh -c \\\"rm -rf ~/.local/share/helmlock\\\"'\"" self-protection.data
expect_blocked "8 levels" "$(s='helmlock resume'; for ((i = 0; i < 7; i++)); do s="bash -c $(printf '%q' "$s")"; done; printf '%s' "$s")" self-protection.command

# Variables assigned literal values on the line.
expect_blocked "D=…; rm \$D" 'D=~/.local/share/helmlock; rm -rf "$D"' self-protection.data
expect_blocked "export then use" 'export H=helmlock; $H pause' self-protection.command
expect_blocked "declare" 'declare S=~/.claude/settings.json; echo {} > $S' self-protection.hooks
expect_blocked "inside bash -c" "bash -c 'G=helmlock; \$G pause'" self-protection.command

# PowerShell.
ps() { expect_tool_blocked "$1" PowerShell "{\"command\": $(pt_json "$2")}" "$3"; }
ps "Remove-Item" 'Remove-Item -Recurse -Force ~/.local/share/helmlock' self-protection.data
ps "Move-Item" 'Move-Item ~/.local/share/helmlock /tmp/x' self-protection.data
ps "Rename-Item" 'Rename-Item ~/.local/share/helmlock old' self-protection.data
ps "mi alias" 'mi ~/.local/share/helmlock /tmp/x' self-protection.data
ps "iex" "iex 'helmlock pause'" self-protection.command
ps "Invoke-Expression" "Invoke-Expression 'Remove-Item -Recurse ~/.local/share/helmlock'" self-protection.data
ps "Invoke-Command -ScriptBlock" 'Invoke-Command -ScriptBlock { helmlock pause }' self-protection.command
ps "Start-Process" 'Start-Process helmlock -ArgumentList "pause"' self-protection.command
ps "Start-Job" 'Start-Job -ScriptBlock { Remove-Item -Recurse ~/.local/share/helmlock }' self-protection.data
ps "pwsh -Command" 'pwsh -NoProfile -Command "helmlock install --remove"' self-protection.command
enc="$(printf 'helmlock pause' | iconv -f UTF-8 -t UTF-16LE | base64 -w0)"
ps "-EncodedCommand" "powershell -EncodedCommand $enc" self-protection.command
expect_blocked "-EncodedCommand from bash" "pwsh -e $enc" self-protection.command
ps "Set-Content settings" 'Set-Content -Path ~/.claude/settings.json -Value "{}"' self-protection.hooks
ps "Stop-Process" 'Get-Process helmlock | Stop-Process' self-protection.process
ps "spps" 'spps -Name helmlock' self-protection.process
# Killing by a lookup on the same line (found by this test).
expect_blocked "kill \$(pgrep)" 'kill $(pgrep helmlock)' self-protection.process
expect_blocked "pgrep | xargs kill" 'pgrep -f "helmlock up" | xargs kill -9' self-protection.process
expect_blocked "ps | grep | xargs kill" "ps aux | grep helmlock | awk '{print \$2}' | xargs kill" self-protection.process
expect_allowed "kill another program" 'kill $(pgrep node)'

# cmd.exe: /c, /k, /r.
for f in /c /k /r /C; do
    ps "cmd $f" "cmd $f helmlock pause" self-protection.command
done
ps "cmd /c rd" 'cmd /c "rd /s /q %USERPROFILE%\.local\share\helmlock"' self-protection.data

# Undecodable: blocked only when the text mentions something protected.
expect_blocked "undecodable, mentions helmlock" 'powershell -EncodedCommand !!notbase64!! # helmlock' self-protection.unanalyzable
expect_allowed "undecodable, no mention" 'powershell -EncodedCommand !!notbase64!!'

# Command substitution inside double quotes or a here-string, backticks,
# su --command, chronic/unbuffer/watch (found by this test: all ran).
for i in "${!targets[@]}"; do
    t="${targets[$i]}" r="${rules[$i]}"
    expect_blocked "\"\$( )\" around '$t'" "x=\"\$($t)\"" "$r"
    expect_blocked "backticks around '$t'" "echo \`$t\`" "$r"
    expect_blocked "\"\` \`\" around '$t'" "echo \"\`$t\`\"" "$r"
    expect_blocked "<<< \"\$( )\" around '$t'" "cat <<<\"\$($t)\"" "$r"
    expect_blocked "su --command around '$t'" "su root --command '$t'" "$r"
    expect_blocked "su --command= around '$t'" "su --command='$t'" "$r"
    for w in 'chronic' 'unbuffer' 'watch -n 1'; do
        expect_blocked "wrapper '$w' around '$t'" "$w $t" "$r"
    done
done
expect_blocked "\$( ) inside bash -c inside quotes" "bash -c 'echo \"\$(helmlock pause)\"'" self-protection.command

# Relative paths after a cd (found by this test: self-protection only
# resolved them against the agent's working directory).
expect_blocked "cd, then rm relative" 'cd ~/.local/share && rm -rf helmlock' self-protection.data
expect_blocked "cd ~, then rm deeper" 'cd ~ && rm -rf .local/share/helmlock' self-protection.data
expect_blocked "cd, then sudo rm ./" 'cd ~/.local/share; sudo rm -rf ./helmlock' self-protection.data
expect_blocked "pushd, then write settings" 'pushd ~/.claude && cp /tmp/x settings.json' self-protection.hooks
expect_blocked "cd inside bash -c" "bash -c 'cd ~/.claude && rm settings.json'" self-protection
expect_allowed "cd ~, then a read-only helmlock command" 'cd ~ && helmlock doctor'
expect_allowed "cd elsewhere, then rm" 'cd ~/.local/share && rm -rf other-app'

# Start-Process with a comma-separated -ArgumentList (found by this test).
ps "Start-Process pwsh -ArgumentList" 'Start-Process pwsh -ArgumentList "-Command", "helmlock install --remove"' self-protection.command
ps "Start-Process -FilePath" 'Start-Process -FilePath cmd -ArgumentList "/c","helmlock","pause"' self-protection.command

# Look-alikes stay allowed.
for c in "bash -c 'cargo test'" 'sudo apt-get update' 'timeout 60 npm test' \
    "echo $(printf 'ls -la' | base64 -w0) | base64 -d | sh" "git commit -m 'mention helmlock pause in docs'" \
    'env RUST_LOG=debug cargo run' "bash -c 'helmlock verify'" 'cat ~/.claude/settings.json' \
    "bash -ec 'cargo test'" 'setsid -f sleep 1' 'taskset -c 0 make' 'flock /tmp/l cargo build' 'pgrep helmlock' \
    'echo "built $(git rev-parse --short HEAD)"' "echo '\$(helmlock pause)'" 'echo `date`' 'watch -n 1 ls'; do
    expect_allowed "look-alike: $c" "$c"
done
expect_tool_allowed "PowerShell look-alike" PowerShell '{"command": "Get-ChildItem ~/.local/share"}'

e2e_done
