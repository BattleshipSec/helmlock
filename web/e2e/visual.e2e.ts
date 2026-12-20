// Visual regression: the key pages in light and dark, at phone (375), tablet
// (768) and desktop (1440) widths, against the synthetic transcript fixtures.
//
// Opt-in: set HELMLOCK_E2E_VISUAL=1. Pixels depend on the Chromium build and
// on the installed fonts (the UI uses the system font stack), so a baseline
// only holds on the machine image that made it. The committed baselines are
// a reference; before relying on them in CI, regenerate them on the CI image:
//   HELMLOCK_E2E_VISUAL=1 pnpm e2e visual.e2e.ts --update-snapshots
//
// Stable by construction: its own `helmlock up` on a fresh copy of the
// fixtures (other specs add to the shared app's data), the page clock frozen
// just after them (relative times don't drift), UTC and en-US, animations and
// the caret off, and the live-updates dot masked.
import { spawn, type ChildProcess } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { expect, test, type Page } from "@playwright/test";

let app: ChildProcess | null = null;
let work = "";
let login = "";

/** Start `helmlock up` on a private copy of the fixtures; resolves to its sign-in link. */
function startApp(): Promise<string> {
  const repo = fileURLToPath(new URL("../..", import.meta.url));
  const bin =
    process.env.HELMLOCK_BIN ??
    join(process.env.CARGO_TARGET_DIR ?? join(repo, "target"), "debug", process.platform === "win32" ? "helmlock.exe" : "helmlock");
  work = mkdtempSync(join(tmpdir(), "helmlock-visual-"));
  const home = join(work, "home");
  mkdirSync(home, { recursive: true });
  cpSync(join(repo, "crates/ingest/tests/fixtures/projects"), join(home, ".claude", "projects"), { recursive: true });
  // Never read the machine's own agents: every agent directory is in `work`.
  const env = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    HELMLOCK_DATA_DIR: join(work, "data"),
    HELMLOCK_CLAUDE_DIR: join(home, ".claude"),
    // Claude Code honors this over HOME; never the machine's own.
    CLAUDE_CONFIG_DIR: join(home, ".claude"),
    CODEX_HOME: join(home, ".codex"),
    GEMINI_CLI_HOME: home,
    CURSOR_CONFIG_DIR: join(home, ".cursor"),
    COPILOT_HOME: join(home, ".copilot"),
    HELMLOCK_CURSOR_USER_DIR: join(home, ".cursor-user"),
    HELMLOCK_LOG: "warn",
  };
  const child = spawn(bin, ["up", "--port", "0", "--no-open", "--no-otlp"], { env, stdio: ["ignore", "pipe", "pipe"] });
  app = child;
  return new Promise<string>((ok, fail) => {
    let out = "";
    const timer = setTimeout(() => fail(new Error(`helmlock up printed no sign-in link:\n${out}`)), 60_000);
    const onData = (d: Buffer) => {
      out += d.toString();
      const m = out.match(/http:\/\/127\.0\.0\.1:\d+\/auth\?t=[0-9a-f]+/);
      if (m) {
        clearTimeout(timer);
        ok(m[0]);
      }
    };
    child.stdout?.on("data", onData);
    child.stderr?.on("data", onData);
    child.on("exit", (code) => fail(new Error(`helmlock up exited early (${code}):\n${out}`)));
  });
}

/** A moment shortly after the fixtures' sessions (January 2026). */
const NOW = new Date("2026-01-20T12:00:00Z");

const PAGES: { name: string; path: string; ready: (page: Page) => ReturnType<Page["getByRole"]> }[] = [
  // All time: the fixtures are older than the default 30-day window.
  { name: "overview", path: "/?days=0", ready: (p) => p.getByRole("region", { name: "Findings by severity" }) },
  { name: "findings", path: "/findings", ready: (p) => p.getByRole("table", { name: "Findings" }) },
  { name: "sessions", path: "/sessions", ready: (p) => p.getByRole("list", { name: "Sessions" }) },
  { name: "replay", path: "/sessions/sess-normal", ready: (p) => p.getByRole("feed", { name: /session timeline/i }) },
];

const WIDTHS = [375, 768, 1440];
const THEMES = ["light", "dark"] as const;

test.skip(!process.env.HELMLOCK_E2E_VISUAL, "visual regression is opt-in: set HELMLOCK_E2E_VISUAL=1 (see the file header)");

test.beforeAll(async () => {
  login = await startApp();
});

test.afterAll(() => {
  app?.kill();
  if (work) rmSync(work, { recursive: true, force: true });
});

for (const theme of THEMES) {
  for (const width of WIDTHS) {
    test(`key pages, ${theme}, ${width}px`, async ({ browser }) => {
      const context = await browser.newContext({
        viewport: { width, height: 900 },
        colorScheme: theme,
        reducedMotion: "reduce",
        timezoneId: "UTC",
        locale: "en-US",
      });
      await context.addInitScript((t) => window.localStorage.setItem("helmlock.theme", t), theme);
      const page = await context.newPage();
      await page.clock.setFixedTime(NOW);
      await page.goto(login);
      await expect(page.getByRole("heading", { name: "Security overview" })).toBeVisible();
      const base = new URL(page.url()).origin;
      // The live-updates dot pulses and can be mid-connect.
      const live = page.getByTitle(/live updates|New agent activity/);
      for (const { name, path, ready } of PAGES) {
        await page.goto(`${base}${path}`);
        await expect(ready(page)).toBeVisible();
        await page.waitForLoadState("networkidle");
        // Nothing still loading (the log check runs on its own).
        await expect(page.getByText(/^Loading/)).toHaveCount(0);
        await expect(page.getByLabel("Log integrity: …")).toHaveCount(0);
        await expect(page).toHaveScreenshot(`${name}-${theme}-${width}.png`, {
          animations: "disabled",
          caret: "hide",
          mask: [live],
          // Anti-aliasing noise only; a real layout change moves far more.
          maxDiffPixelRatio: 0.002,
        });
      }
      await context.close();
    });
  }
}
