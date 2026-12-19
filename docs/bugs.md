# Bug triage: pre-launch bug bash (2026-12-19)

What the pre-launch bug bash found and where each item stands. Priorities: **P0** data loss or security, **P1** a broken feature, **P2** confusing or unreliable, **P3** cosmetic. Every P0 and P1 is fixed with a test; P2 and P3 stay listed unless the fix was trivial. How the bash was run, and what couldn't run here, is at the end.

No P0 or P1 was found.

| ID | Priority | Area | Description | Repro | Status |
|---|---|---|---|---|---|
| B1 | P2 | web tests | Web tests failed now and then on timing alone: Testing Library's 1 s default for `findBy*`/`waitFor` is shorter than the first render in a test file takes on a loaded machine. The first test of `App.test.tsx` failed most often. | Run three `pnpm -C web exec vitest run` at once while `cargo test` runs: 10 of 12 runs failed before the fix, 0 of 12 after. | Fixed in 16bbd54 (5 s async limit, 20 s test timeout) |
| B2 | P2 | ingest (Codex, Cursor, Gemini) | A numeric timestamp of `i64::MIN` seconds overflowed when converted to milliseconds: a panic in debug builds, a wrong time in release builds (release doesn't check overflow). Found by the robustness test. | A Gemini record `{"id":"m3","timestamp":-9223372036854775808,"type":"gemini"}` through `gemini::fuzz_line`. | Fixed in 49a4046 (negative numeric timestamps are no timestamp; regression test `numeric_timestamps_at_the_edges`) |
| B3 | P3 | `doctor` | On a machine without Claude Code, `doctor` warned that the helmlock hook isn't installed in `~/.claude/settings.json` and suggested installing it. | Empty `HOME`, then `helmlock doctor`. | Fixed in 9875d61 (an `ok` line says Claude Code isn't set up; test in `hook_checks_cover_missing_stale_and_current`) |
| B4 | P3 | `doctor` | Right after `helmlock install`, `doctor` warns "N bytes of hook data are waiting in the spool": the install's own integrity receipt. It's accurate and goes away after the next import, but reads like a problem on a fresh setup. | Empty `HOME` and data dir, `mkdir ~/.claude`, `helmlock install --agent claude-code`, `helmlock doctor`. | Open |
| B5 | P3 | `install` | `--agent copilot` is refused (the value is `copilot-cli`); clap suggests the right value, so it's actionable. Accepting `copilot` and `gemini` as aliases would be friendlier. | `helmlock install --agent copilot` | Open |
| B6 | P2 | e2e, accessibility | Colour contrast isn't gated by the new axe checks yet: the Violet night palette landed just before the bash and has never had an axe run, so contrast findings are recorded as Playwright annotations instead of failing CI. | CI's e2e job, `pages.e2e.ts`. | Open: look at the annotations of the first CI run, fix any contrast issue, then let `color-contrast` fail the run like the other rules |
| B7 | P2 | performance | The first import is slow at scale: about 1,000 events a second, so 5,000 synthetic sessions (169,000 events) took about 3 minutes, on one core. It runs only once (a second import takes 0.2 s), but someone with a long history waits that long the first time they run `helmlock`. Not profiled for lack of time. | `scripts/perf-check.sh` (release build) | Open: profile the import (per-event redaction, risk rules, FTS) and batch writes in bigger transactions if that's where the time goes |
| B8 | P3 | performance | `GET /api/v1/overview?days=0` (all time) takes about 640 ms at 5,000 sessions; the default 30-day view takes about 270 ms. Every other endpoint the UI loads answers in under 60 ms. | `scripts/perf-check.sh` | Open |

## How it was run

1. **Flaky tests:** `cargo test --workspace` five times (all passed) and `pnpm -C web test` five times (all passed on an idle machine). Under parallel load the web suite failed often (B1). macOS and Windows can't run in the container; CI covers them.
2. **Fuzzing:** the container has no nightly toolchain or cargo-fuzz, so `crates/cli/tests/robustness.rs` stands in for the `fuzz/` targets and adds the hook input parsers, the evidence verifier, the text detectors and a full `helmlock import`. After the B2 fix, five minutes per target found nothing more: about 15.8 million Claude Code transcript lines, 3.8 million Codex/Cursor/Gemini lines, 1.7 million OTLP requests, 630,000 evidence bundles, 540,000 spool lines, 330,000 detector texts, 165,000 hook payloads without a data directory, 82,000 full hook runs with one, and 4,395 imports of 200 mutated lines each. **Not done:** coverage-guided runs with cargo-fuzz (needs nightly; run `cargo +nightly fuzz run <target>` for each target in `fuzz/` before a release), and longer robustness runs.
3. **Real transcripts:** the read-only host transcript mount was empty in this container, so no real-data import was possible. Nothing to report.
4. **Docs commands:** `scripts/check-doc-commands.sh` (new, in CI on Linux) checks 88 examples in `README.md` and `docs/*.md`; 16 are run. All passed: no doc example needed fixing.
5. **Fresh machine:** with an empty `HOME` and data directory, `doctor`, then each agent's directory created one at a time with `install --agent X --dry-run`, `install --agent X` and `doctor`. Output was correct and actionable throughout (B3 fixed, B4 and B5 open). Installing again is a no-op, and `uninstall --dry-run` lists every hook.
6. **Performance:** `crates/cli/examples/gen_history.rs` and `scripts/perf-check.sh`; results below.
7. **Playwright:** `web/e2e/pages.e2e.ts` visits every page in the fixtures, empty, demo and team states, fails on console errors, failed requests and serious axe violations, and checks keyboard navigation. Browsers can't be downloaded here, so it was only listed and typechecked; the global setup was run headlessly (all four apps start; the team admin signs in, and every API the team UI loads answers 200). `@axe-core/playwright` installed through the firewall (DECISIONS #186).

## Performance

One run, release build, Linux dev container, synthetic history from `gen_history` (5,000 sessions in 60 projects, 173,856 records, 168,856 events, over the last 90 days). The measurement isn't repeated, so treat the numbers as rough.

- **First import:** 172.7 s (B7). **Second import** with nothing new: 0.2 s. Database: about 410 MB.
- **API, median of 5 requests:**

| Endpoint | ms | Bytes |
|---|---|---|
| `/api/v1/overview` (30 days) | 265 | 9,947 |
| `/api/v1/overview?days=0` | 636 | 12,499 |
| `/api/v1/sessions?limit=10000` | 43 | 2,018,147 |
| `/api/v1/risks` | 30 | 152,894 |
| `/api/v1/risks/summary` | 33 | 1,193 |
| `/api/v1/search?q=cargo` | 22 | 34,302 |
| `/api/v1/search?q=.env risk:high` | 16 | 24 |
| `/api/v1/files` | 37 | 66,866 |
| `/api/v1/inventory` | 2 | 981 |
| `/api/v1/controls` | 56 | 10,049 |
| `/api/v1/sessions/{id}/events` | 2 | 36,834 |

- **Hook latency** (`bench_hook`, 300 runs per scenario, `--max-p99-ms 60`): passed. The worst p99 was 8.4 ms (the provenance rule with a 500-result session); the fast path's p99 was 4.7 ms.
- No missing index or N+1 query stood out: apart from the overview, every endpoint stays well under 100 ms at this size.

## For the session replay and causal-chain work

Nothing found in `SessionPage.tsx`, `ChainPage.tsx`, `EventCards.tsx` or the chain and injection code during this bash. The new e2e test opens one session and one causal chain in each state, so a console error there will show up in CI.
