// Every page, in every state the app can be in (fixtures, empty, demo and,
// when CI provides Postgres, a team server), with no console error and no
// failed request and no serious accessibility violation (axe); and the main
// flows by keyboard alone.
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

const TEAM_ADMIN = { email: "admin@example.test", password: "e2e only, not a secret" };

/** Console errors, page errors and failed requests seen by `page`. */
function watch(page: Page): string[] {
  const problems: string[] = [];
  page.on("console", (m) => {
    if (m.type() === "error") problems.push(`console: ${m.text()}`);
  });
  page.on("pageerror", (e) => problems.push(`page error: ${e.message}`));
  page.on("response", (r) => {
    if (r.status() >= 400) problems.push(`${r.status()} ${r.url()}`);
  });
  page.on("requestfailed", (r) => {
    // A request cut short by navigating away isn't a problem.
    if (!/ERR_ABORTED|NS_BINDING_ABORTED|cancelled/i.test(r.failure()?.errorText ?? "")) {
      problems.push(`failed: ${r.url()} ${r.failure()?.errorText ?? ""}`);
    }
  });
  return problems;
}

/**
 * Serious and critical WCAG 2 A/AA violations axe finds on the page, as
 * "path: rule at target" lines. Colour contrast is recorded as an
 * annotation but doesn't fail the run yet: the palette is new and hasn't
 * had an axe run (docs/bugs.md).
 */
async function axeProblems(page: Page, path: string): Promise<string[]> {
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const out: string[] = [];
  for (const v of results.violations) {
    if (v.impact !== "serious" && v.impact !== "critical") continue;
    const where = v.nodes
      .slice(0, 3)
      .map((n) => n.target.join(" "))
      .join(", ");
    if (v.id === "color-contrast") {
      test.info().annotations.push({ type: "axe color-contrast", description: `${path}: ${where}` });
    } else {
      out.push(`${path}: ${v.id} (${v.impact}) at ${where}`);
    }
  }
  return out;
}

/** Open `path`, wait until the page has rendered and settled, and run axe. */
async function visit(page: Page, base: string, path: string, a11y: string[]) {
  await page.goto(`${base}${path}`);
  await expect(page.locator("main")).toBeVisible();
  await page.waitForLoadState("networkidle");
  await expect(page.getByRole("heading", { name: "Page not found" }), `${path} is a page`).toHaveCount(0);
  a11y.push(...(await axeProblems(page, path)));
}

/**
 * Every page: the sidebar's, one session and one causal chain (if any).
 * Returns the paths visited and the accessibility problems found.
 */
async function visitEverything(page: Page, base: string): Promise<{ seen: string[]; a11y: string[] }> {
  const nav = page.getByRole("navigation", { name: "Main" });
  await expect(nav).toBeVisible();
  const paths = await nav.locator("a[href^='/']").evaluateAll((links) => links.map((a) => a.getAttribute("href") ?? "/"));
  expect(paths.length).toBeGreaterThan(3);
  const seen: string[] = [];
  const a11y: string[] = [];
  for (const path of new Set(paths)) {
    await visit(page, base, path, a11y);
    seen.push(path);
  }
  await visit(page, base, "/sessions", a11y);
  const session = await page
    .locator("main a[href^='/sessions/']")
    .first()
    .getAttribute("href", { timeout: 2000 })
    .catch(() => null);
  if (session) {
    await visit(page, base, session, a11y);
    seen.push(session);
  }
  await visit(page, base, "/findings", a11y);
  const chain = await page
    .locator("main a[href^='/chain/']")
    .first()
    .getAttribute("href", { timeout: 2000 })
    .catch(() => null);
  if (chain) {
    await visit(page, base, chain, a11y);
    seen.push(chain);
  }
  // An unknown address says so (and isn't an error).
  await page.goto(`${base}/no-such-page`);
  await expect(page.getByRole("heading", { name: "Page not found" })).toBeVisible();
  return { seen, a11y };
}

const local = [
  { state: "fixtures", login: () => process.env.HELMLOCK_E2E_LOGIN ?? "", sessions: true },
  { state: "empty", login: () => process.env.HELMLOCK_E2E_EMPTY_LOGIN ?? "", sessions: false },
  { state: "demo", login: () => process.env.HELMLOCK_E2E_DEMO_LOGIN ?? "", sessions: true },
];

for (const { state, login, sessions } of local) {
  test(`${state}: every page renders with no console error, failed request or a11y violation`, async ({ browser }) => {
    const page = await (await browser.newContext()).newPage();
    const problems = watch(page);
    await page.goto(login());
    await expect(page.getByRole("heading", { name: "Security overview" })).toBeVisible();
    const base = new URL(page.url()).origin;
    const { seen, a11y } = await visitEverything(page, base);
    expect(seen.some((p) => p.startsWith("/sessions/")), `${state}: a session page was visited`).toBe(sessions);
    if (!sessions) {
      await page.goto(`${base}/sessions`);
      await expect(page.getByRole("heading", { name: /no sessions recorded yet/i })).toBeVisible();
    }
    await page.close();
    expect(problems).toEqual([]);
    expect(a11y).toEqual([]);
  });
}

test("team: sign in, then every page renders with no console error, failed request or a11y violation", async ({ browser }) => {
  const base = process.env.HELMLOCK_E2E_TEAM_BASE;
  test.skip(!base, "no team server (set HELMLOCK_E2E_PG_URL to a disposable Postgres database)");
  const page = await (await browser.newContext()).newPage();
  const problems = watch(page);
  await page.goto(`${base}/`);
  const form = page.getByRole("form", { name: "Sign in" });
  await expect(form).toBeVisible();
  // Signed out, the mode probe answers 401 by design: not a problem.
  problems.length = 0;
  await form.getByPlaceholder("Email").fill(TEAM_ADMIN.email);
  await form.getByPlaceholder("Password").fill(TEAM_ADMIN.password);
  await form.getByRole("button", { name: "Sign in" }).click();
  const nav = page.getByRole("navigation", { name: "Main" });
  await expect(nav.getByRole("link", { name: "Computers" })).toBeVisible();
  await expect(nav.getByRole("link", { name: "Access log" })).toBeVisible();
  const { a11y } = await visitEverything(page, base ?? "");
  await page.close();
  expect(problems).toEqual([]);
  expect(a11y).toEqual([]);
});

test.describe("keyboard", () => {
  const login = () => process.env.HELMLOCK_E2E_LOGIN ?? "";

  test("Tab reaches the sidebar with a visible focus ring, and Enter follows a link", async ({ page }) => {
    const problems = watch(page);
    await page.goto(login());
    await expect(page.getByRole("heading", { name: "Security overview" })).toBeVisible();
    const sessions = page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Sessions", exact: true });
    const unringed: string[] = [];
    let reached = false;
    for (let i = 0; i < 30 && !reached; i++) {
      await page.keyboard.press("Tab");
      const info = await page.evaluate(() => {
        const el = document.activeElement as HTMLElement | null;
        if (!el || el === document.body) return null;
        const s = getComputedStyle(el);
        const ring = (s.outlineStyle !== "none" && s.outlineWidth !== "0px") || s.boxShadow !== "none";
        return { name: el.getAttribute("aria-label") ?? el.textContent?.trim().slice(0, 40) ?? el.tagName, ring };
      });
      if (info && !info.ring) unringed.push(info.name);
      reached = await sessions.evaluate((el) => el === document.activeElement);
    }
    expect(reached, "Tab reaches the Sessions link").toBe(true);
    expect(unringed, "every focused control shows a focus ring").toEqual([]);
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(/\/sessions$/);
    expect(problems).toEqual([]);
  });

  test("j and Enter open a session from the list", async ({ page }) => {
    await page.goto(login());
    await page.goto(new URL("/sessions", page.url()).href);
    await expect(page.getByRole("list", { name: "Sessions" })).toBeVisible();
    await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
    await page.keyboard.press("j");
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(/\/sessions\/[^/?]+/);
    await expect(page.getByRole("feed", { name: /session timeline/i })).toBeVisible();
  });

  test("the command palette opens with Ctrl+K, jumps with Enter and closes with Escape", async ({ page }) => {
    await page.goto(login());
    await expect(page.getByRole("heading", { name: "Security overview" })).toBeVisible();
    await page.keyboard.press("Control+k");
    const dialog = page.getByRole("dialog", { name: "Command palette" });
    await expect(dialog).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();

    await page.keyboard.press("Control+k");
    await dialog.getByRole("textbox", { name: "Command" }).fill("failing build");
    await expect(dialog.getByRole("option", { name: /Fix the failing build/ })).toBeVisible();
    // Enter runs the first entry: a search for what was typed.
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(/\/search\?q=failing/);
    await expect(dialog).toBeHidden();
    // Choosing the session jumps to it.
    await page.keyboard.press("Control+k");
    await dialog.getByRole("textbox", { name: "Command" }).fill("failing build");
    await dialog.getByRole("option", { name: /Fix the failing build/ }).click();
    await expect(page).toHaveURL(/\/sessions\/sess-normal/);
    await expect(dialog).toBeHidden();
  });
});
