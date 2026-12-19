#!/usr/bin/env bash
# Check that the `helmlock ...` examples in README.md and docs/*.md work as
# written, against the built binary and a throwaway data directory.
#
#   scripts/check-doc-commands.sh [path/to/helmlock]
#
# The binary defaults to $HELMLOCK_BIN, then target/debug/helmlock.
#
# Every `helmlock ...` line inside a fenced code block is checked:
# - its subcommands must exist and every `--flag` must be one that
#   subcommand accepts (read from `--help`);
# - commands that are safe offline (read-only commands, `policy test`,
#   `doctor`, `install --dry-run`, policy changes in the throwaway data
#   directory, ...) and have no placeholders are also run, in document
#   order, and must succeed.
# Everything else (servers, logins, approvals, real installs, examples
# with placeholders such as <id>) is only parse-checked.
#
# HOME and every agent directory point into a temp dir, so nothing on this
# machine is read or changed. Uses only bash, awk, grep and sed.

set -uo pipefail
shopt -s nullglob

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bin="${1:-${HELMLOCK_BIN:-$root/target/debug/helmlock}}"
# Absolute, so it still works after the script changes directory.
[[ "$bin" = /* ]] || bin="$PWD/$bin"
if [[ ! -x "$bin" ]]; then
    echo "check-doc-commands: no helmlock binary at $bin (build it with cargo build -p helmlock)" >&2
    exit 2
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export HOME="$tmp/home"
export USERPROFILE="$HOME"
export XDG_CONFIG_HOME="$HOME/.config"
export XDG_DATA_HOME="$HOME/.local/share"
export HELMLOCK_DATA_DIR="$tmp/data"
export HELMLOCK_LOG=error
export HELMLOCK_CLAUDE_DIR="$HOME/.claude"
export CODEX_HOME="$HOME/.codex"
export GEMINI_CLI_HOME="$HOME"
export CURSOR_CONFIG_DIR="$HOME/.cursor"
export COPILOT_HOME="$HOME/.copilot"
export HELMLOCK_CURSOR_USER_DIR="$HOME/.cursor-user"
unset HELMLOCK_DATABASE_URL HELMLOCK_SERVER_URL
mkdir -p "$HOME"
cd "$tmp" || exit 2

# Help text per subcommand path, cached.
declare -A help_cache
help_of() {
    local key="k:$*"
    if [[ -z "${help_cache[$key]+x}" ]]; then
        # shellcheck disable=SC2086
        help_cache[$key]="$("$bin" "$@" --help 2>&1)" || help_cache[$key]=""
    fi
    printf '%s' "${help_cache[$key]}"
}

# Subcommand names listed under "Commands:" in a help text.
subcommands_of() {
    help_of "$@" | awk '/^Commands:/{on=1; next} on && /^[^ ]/{on=0} on && /^  [a-z]/{print $1}'
}

# Commands run for real (by subcommand path, then an optional flag that must
# be present). Anything else is parse-checked only.
runnable() {
    local path="$1" line="$2"
    case "$path" in
        # A managed install exists only on a machine an MDM set up.
        "doctor") [[ "$line" != *"--managed"* ]] ;;
        "verify" | "search" | "coverage" | "discover" | "hook-fields" | "skills" | \
            "policy test" | "policy preset" | "policy set" | "policy simulate" | \
            "sinks list" | "exempt list" | "canary list" | "pause" | "resume" | "")
            return 0 ;;
        "install" | "uninstall") [[ "$line" == *"--dry-run"* ]] ;;
        *) return 1 ;;
    esac
}

failures=0
checked=0
ran=0
fail() {
    echo "FAIL $1"
    shift
    printf '     %s\n' "$@"
    failures=$((failures + 1))
}

docs=("$root/README.md")
for f in "$root"/docs/*.md; do
    case "$(basename "$f")" in
        # Plans and the history of past milestones describe commands as
        # they were planned, not as they are.
        plan*.md | phase-c-dod.md | v1-dod.md | handoff.md | status.md) continue ;;
    esac
    docs+=("$f")
done

while IFS=$'\t' read -r where mode line; do
    # Drop a prompt and a trailing comment (two spaces or more before '#').
    line="${line#\$ }"
    line="$(printf '%s' "$line" | sed -E 's/[[:space:]]{2,}#.*$//; s/[[:space:]]+$//')"
    [[ "$line" =~ ^helmlock([[:space:]]|$) ]] || continue
    checked=$((checked + 1))

    # Words with quoted strings collapsed, for the parse check.
    flat="$(printf '%s' "$line" | sed -E "s/'[^']*'/ARG/g; s/\"[^\"]*\"/ARG/g")"
    read -ra words <<<"$flat"
    path=""
    i=1
    while ((i < ${#words[@]})); do
        w="${words[$i]}"
        if subcommands_of $path | grep -qxF -- "$w"; then
            path="${path:+$path }$w"
            i=$((i + 1))
        else
            break
        fi
    done
    if ((i < ${#words[@]})) && [[ -z "$path" ]] && [[ "${words[$i]}" != -* ]]; then
        fail "$where: unknown command" "$line"
        continue
    fi
    help="$(help_of $path)"
    bad=""
    for w in "${words[@]:$i}"; do
        case "$w" in
            --*) flag="${w%%=*}" ;;
            -[a-zA-Z]) flag="$w" ;;
            *) continue ;;
        esac
        if ! grep -qE -- "(^|[[:space:],])${flag}([[:space:],=<]|$)" <<<"$help"; then
            bad="$bad $flag"
        fi
    done
    if [[ -n "$bad" ]]; then
        fail "$where: unknown option(s)$bad for 'helmlock $path'" "$line"
        continue
    fi

    # Placeholders (<id>, exm_…, files the example assumes) mean parse-check only.
    if [[ "$mode" == parse || "$line" == *"<"* || "$line" == *"…"* || "$line" =~ \.(json|toml)([[:space:]]|$) ]] \
        || ! runnable "$path" "$line" || [[ -z "$path" && "$line" != *"--"* ]]; then
        continue
    fi
    ran=$((ran + 1))
    [[ -n "${VERBOSE:-}" ]] && echo "run  $where: $line"
    # The line is our own documentation, and anything outside quotes that the
    # shell would act on (substitutions, pipes, redirects, lists) is rejected
    # here, so word splitting with quotes is all eval does.
    if [[ "$line" == *'$('* || "$line" == *'`'* || "$flat" =~ [\;\|\&\>\$] ]]; then
        fail "$where: not a simple command" "$line"
        continue
    fi
    eval "set -- ${line#helmlock}"
    out="$(timeout 120 "$bin" "$@" </dev/null 2>&1)"
    code=$?
    # `policy test` exits 2 when the decision is block, like the hook.
    if [[ $code -eq 2 && "$path" == "policy test" && "$out" == *"Decision:"* ]]; then
        code=0
    fi
    # `search` on the throwaway data dir has nothing to search yet (exit 1).
    if [[ $code -eq 1 && "$path" == "search" && "$out" == *"Nothing recorded yet"* ]]; then
        code=0
    fi
    if [[ $code -ne 0 ]]; then
        fail "$where: exit $code" "$line" "$(printf '%s' "$out" | tail -5)"
    fi
done < <(awk '
    FNR == 1 { fence = 0 }
    /^[[:space:]]*```/ { fence = !fence; next }
    fence && /^[[:space:]]*(\$ )?helmlock([[:space:]]|$)/ {
        sub(/^[[:space:]]*/, "")
        printf "%s:%d\trun\t%s\n", FILENAME, FNR, $0
    }
    # The command table in README.md: the `...` spans of the first cell, as
    # usage (`[--flag X]`), so parse-checked only.
    FILENAME ~ /(README|cli)\.md$/ && /^\| `/ {
        row = $0
        gsub(/\\\|/, " ", row)
        split(row, cell, "|")
        s = cell[2]
        while (match(s, /`[^`]*`/)) {
            cmd = substr(s, RSTART + 1, RLENGTH - 2)
            s = substr(s, RSTART + RLENGTH)
            gsub(/[][]/, "", cmd)
            if (cmd !~ /^helmlock/) cmd = "helmlock " cmd
            printf "%s:%d\tparse\t%s\n", FILENAME, FNR, cmd
        }
    }' "${docs[@]}" | sed "s#^$root/##")

echo "check-doc-commands: $checked examples checked, $ran run, $failures failed"
if [[ $checked -eq 0 ]]; then
    echo "check-doc-commands: no examples found (is the extraction broken?)" >&2
    exit 1
fi
[[ $failures -eq 0 ]]
