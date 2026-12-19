#!/usr/bin/env bash
# scripts/check-doc-commands.sh: every `helmlock ...` example in README.md
# and docs/*.md parses (and the safe ones run). Then the checker itself is
# checked on a throwaway doc tree: it must catch an unknown command, an
# unknown flag, a safe example that fails, and a shell construct, and must
# not run anything outside its sandbox.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
e2e_setup

script="$E2E_ROOT/scripts/check-doc-commands.sh"
out="$(bash "$script" "$HELMLOCK_BIN" 2>&1)"
rc=$?
expect_rc 0
expect_contains "$out" "0 failed"
checked="$(sed -nE 's/.* ([0-9]+) examples checked.*/\1/p' <<<"$out")"
((${checked:-0} >= 50)) || fail "only ${checked:-0} examples found: is the extraction broken?"

# A fake repository with deliberate mistakes.
fake="$E2E_TMP/repo"
mkdir -p "$fake/scripts" "$fake/docs"
cp "$script" "$fake/scripts/"
cat >"$fake/README.md" <<'MD'
# fake

```bash
helmlock policy test 'cat ~/.ssh/id_rsa'
helmlock sinks list
```
MD
marker="$E2E_TMP/should-not-exist"
cat >"$fake/docs/broken.md" <<MD
# broken

\`\`\`bash
helmlock no-such-command
helmlock sinks list --no-such-flag
helmlock policy preset no-such-preset
helmlock policy test 'ls' ; touch $marker
helmlock search "\$(touch $marker)"
\`\`\`
MD
out="$(bash "$fake/scripts/check-doc-commands.sh" "$HELMLOCK_BIN" 2>&1)"
rc=$?
expect_rc 1
expect_contains "$out" "docs/broken.md:4: unknown command"
expect_contains "$out" "docs/broken.md:5: unknown option(s) --no-such-flag"
expect_contains "$out" "docs/broken.md:6: exit"
expect_contains "$out" "docs/broken.md:7: not a simple command"
expect_contains "$out" "docs/broken.md:8: not a simple command"
expect_contains "$out" "5 failed"
expect_not_contains "$out" "README.md"
[[ ! -e "$marker" ]] || fail "the checker ran a shell construct from a doc"

# It never touches the caller's HOME or data directory.
[[ ! -e "$HELMLOCK_DATA_DIR/rules.toml" ]] || fail "the checker wrote to the caller's data directory"

e2e_done
