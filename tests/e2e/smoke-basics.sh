#!/usr/bin/env bash
# The smallest end-to-end check: the binary runs, policy test answers, and a
# developer-safe preset blocks an SSH key read, also inside `bash -c`.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
e2e_setup

hl --version
expect_rc 0
expect_contains "$out" "helmlock"

hl policy preset developer-safe
expect_rc 0

hl policy test 'cat ~/.ssh/id_rsa'
expect_contains "$out" "block"
expect_contains "$out" "secret-read.ssh"

hl policy test "bash -c 'cat ~/.ssh/id_rsa'"
expect_contains "$out" "block"

hl policy test 'cargo test'
expect_not_contains "$out" "Decision: block"

e2e_done
