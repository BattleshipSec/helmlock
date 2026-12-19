// User journeys through the app, by real clicks and typing, against
// `helmlock demo` (synthetic sessions with findings, an injection chain and
// secrets). What the page shows is checked against what the REST API returns
// for the same server, so the screen matches what was recorded.
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { expect, test, type Page } from "@playwright/test";

import { api, consoleProblems } from "./support";

const login = () => process.env.HELMLOCK_E2E_DEMO_LOGIN ?? "";
const base = () => login().replace(/\/auth\?.*$/, "");

type Severity = "critical" | "high" | "medium" | "low" | "info";
interface Overview {
  sessions: number;
  sessions_with_findings: number;
  by_severity: Partial<Record<Severity, number>>;
}
interface RiskItem {
  event_id: string;
  session_id: string;
  ts: number;
  summary: string;
  risk: { rule_id: string; severity: Severity; title: string; controls: string[] };
}
interface Session {
  id: string;
  title: string | null;
  event_count: number;
  action_count: number;
}
interface ChainStep {
  relation: string;
  event: { id: string };
}

const DAY = 86_400_000;

async function signIn(page: Page) {
  await page.goto(login());
  await expect(page.getByRole("heading", { name: "Security overview" })).toBeVisible();
}

/** Findings the Findings page lists for an exact severity in the last `days` days. */
async function findingsAt(page: Page, severity: Severity, days: number): Promise<RiskItem[]> {
  const { items } = await api<{ items: RiskItem[] }>(page, `/api/v1/risks?min=${severity}&limit=1000`, base());
  const since = Date.now() - days * DAY;
  return items.filter((i) => i.risk.severity === severity && i.ts >= since);
}

/** The "N findings" line above the Findings table. */
function findingCount(page: Page) {
  return page.getByText(/^\d+ findings?(,|$)/);
}

test("overview: the severity tiles and totals match the API, and a tile opens those findings", async ({ page }) => {
  const problems = consoleProblems(page);
  await signIn(page);
  const o = await api<Overview>(page, "/api/v1/overview?days=30", base());
  const tiles = page.getByRole("region", { name: "Findings by severity" });
  for (const sev of ["critical", "high", "medium", "low"] as const) {
    await expect(tiles.getByRole("link", { name: new RegExp(`^${sev}\\s*:\\s*${o.by_severity[sev] ?? 0}$`, "i") })).toBeVisible();
  }
  const counted = (["critical", "high", "medium", "low"] as const).reduce((n, s) => n + (o.by_severity[s] ?? 0), 0);
  await expect(page.getByRole("link", { name: `See all ${counted} findings` })).toBeVisible();
  const urgent = (o.by_severity.critical ?? 0) + (o.by_severity.high ?? 0);
  await expect(page.getByRole("status").filter({ hasText: `${urgent} high-severity findings` })).toBeVisible();
  await expect(
    page.getByText(`${o.sessions_with_findings} sessions had findings in the last 30 days (${o.sessions} sessions recorded in all)`),
  ).toBeVisible();

  // The time window lives in the URL, and the tiles follow it.
  await page.getByRole("radio", { name: "All time" }).click();
  await expect(page).toHaveURL(/\/\?days=0$/);
  const all = await api<Overview>(page, "/api/v1/overview?days=0", base());
  await expect(tiles.getByRole("link", { name: new RegExp(`^critical\\s*:\\s*${all.by_severity.critical ?? 0}$`, "i") })).toBeVisible();
  await page.getByRole("radio", { name: "30 days" }).click();
  await expect(page).toHaveURL(`${base()}/`);

  // The critical tile lands on the Findings page, filtered, with the same count.
  await tiles.getByRole("link", { name: /^critical\s*:/i }).click();
  await expect(page).toHaveURL(/\/findings\?severity=critical&days=30$/);
  const critical = await findingsAt(page, "critical", 30);
  expect(critical.length).toBe(o.by_severity.critical);
  await expect(findingCount(page)).toHaveText(new RegExp(`^${critical.length} findings?`));
  const table = page.getByRole("table", { name: "Findings" });
  await expect(table.locator("tbody > tr")).toHaveCount(critical.length);
  for (const f of critical) await expect(table.getByText(f.risk.title, { exact: true })).toBeVisible();
  expect(problems).toEqual([]);
});

test("findings: rule, severity and clear filters narrow the table to what the API returns", async ({ page }) => {
  const problems = consoleProblems(page);
  await signIn(page);
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Findings" }).click();
  await expect(page.getByRole("heading", { name: "Findings", level: 1 })).toBeVisible();
  const table = page.getByRole("table", { name: "Findings" });
  const { items: all } = await api<{ items: RiskItem[] }>(page, "/api/v1/risks?limit=1000", base());
  await expect(findingCount(page)).toHaveText(new RegExp(`^${all.length} findings`));
  await expect(table.locator("tbody > tr")).toHaveCount(Math.min(all.length, 100));

  // A rule, chosen from the select by its title and count.
  const { rules } = await api<{ rules: { rule_id: string; title: string; count: number }[] }>(
    page,
    "/api/v1/risks/summary",
    base(),
  );
  const rule = rules.find((r) => r.count > 1) ?? rules[0];
  expect(rule).toBeTruthy();
  if (!rule) return;
  await page.getByLabel("Rule").selectOption({ label: `${rule.title} (${rule.count})` });
  await expect(page).toHaveURL(new RegExp(`rule=${rule.rule_id.replace(/\./g, "\\.")}`));
  await expect(findingCount(page)).toHaveText(new RegExp(`^${rule.count} findings?`));
  await expect(table.locator("tbody > tr")).toHaveCount(rule.count);
  // The policy simulator appears for one rule.
  await expect(page.getByText(/what if|would have/i).first()).toBeVisible();

  // Severity on top of it, then clear everything.
  await page.getByLabel("Rule").selectOption("");
  await page.getByLabel("Severity").selectOption({ label: "High and above" });
  await expect(page).toHaveURL(/min=high/);
  const { items: high } = await api<{ items: RiskItem[] }>(page, "/api/v1/risks?min=high&limit=1000", base());
  await expect(findingCount(page)).toHaveText(new RegExp(`^${high.length} findings`));
  // Every row's severity badge (the first cell) is high or critical.
  const badges = await table.locator("tbody > tr > td:first-child").allTextContents();
  expect(badges.length).toBe(Math.min(high.length, 100));
  for (const b of badges) expect(b.trim()).toMatch(/^(critical|high)$/i);

  await page.getByRole("button", { name: "Clear", exact: true }).click();
  await expect(page).toHaveURL(`${base()}/findings`);
  await expect(findingCount(page)).toHaveText(new RegExp(`^${all.length} findings`));
  await expect(page.getByLabel("Severity")).toHaveValue("");
  expect(problems).toEqual([]);
});

test("control tags: off by default, the switch shows them on findings and the setting survives a reload", async ({ page }) => {
  await signIn(page);
  await page.goto(`${base()}/findings?rule=exfil.secret-after-injection`);
  const toggle = page.getByRole("switch", { name: "Control tags" });
  await expect(toggle).toHaveAttribute("aria-checked", "false");
  const row = page.getByRole("button", { name: /Secret sent to an unexpected destination/ });
  await row.click();
  await expect(row).toHaveAttribute("aria-expanded", "true");
  await expect(page.getByLabel("Relevant controls")).toHaveCount(0);

  await toggle.click();
  await expect(toggle).toHaveAttribute("aria-checked", "true");
  const tags = page.getByLabel("Relevant controls");
  await expect(tags).toBeVisible();
  const { items } = await api<{ items: RiskItem[] }>(page, "/api/v1/risks?rule=exfil.secret-after-injection", base());
  const controls = items[0]?.risk.controls ?? [];
  expect(controls.length).toBeGreaterThan(0);
  await expect(tags.locator("span")).toHaveCount(controls.length);
  await expect(tags).toContainText("CC6.1");

  // Remembered like the theme: still on after a reload, and on the replay too.
  await page.reload();
  await expect(page.getByRole("switch", { name: "Control tags" })).toHaveAttribute("aria-checked", "true");
  await page.getByRole("button", { name: /Secret sent to an unexpected destination/ }).click();
  await expect(page.getByLabel("Relevant controls")).toBeVisible();
  await page.getByRole("switch", { name: "Control tags" }).click();
  await expect(page.getByLabel("Relevant controls")).toHaveCount(0);
});

test("trace it back: from a finding to the replay, then to the causal chain the API reports", async ({ page }) => {
  const problems = consoleProblems(page);
  await signIn(page);
  await page.goto(`${base()}/findings?rule=exfil.secret-after-injection`);
  await page.getByRole("button", { name: /Secret sent to an unexpected destination/ }).click();
  await page.getByRole("link", { name: "Open in replay" }).click();
  await expect(page).toHaveURL(/\/sessions\/demo-checkout\?event=[0-9a-f]+/);
  const eventId = new URL(page.url()).searchParams.get("event") ?? "";
  const session = await api<Session>(page, "/api/v1/sessions/demo-checkout", base());
  await expect(page.getByRole("heading", { name: session.title ?? "" })).toBeVisible();

  // The deep-linked item is the active one, and it offers the trace.
  const feed = page.getByRole("feed", { name: /session timeline/i });
  const active = feed.getByRole("article").filter({ has: page.locator(".ring-primary\\/40") });
  await expect(active).toHaveCount(1);
  await active.getByRole("link", { name: "Why did this happen? Trace it back" }).click();
  await expect(page).toHaveURL(`${base()}/chain/${eventId}`);
  await expect(page.getByRole("heading", { name: "How this happened" })).toBeVisible();

  const chain = await api<{ steps: ChainStep[]; followed?: string }>(page, `/api/v1/events/${eventId}/chain`, base());
  const steps = page.getByRole("list", { name: "Causal chain" }).getByRole("listitem").filter({ has: page.getByRole("link", { name: "Open in replay" }) });
  await expect(steps).toHaveCount(chain.steps.length);
  expect(chain.steps.at(-1)?.relation).toBe("target");
  await expect(steps.last()).toContainText("This event");
  if (chain.steps.some((s) => s.relation === "injection")) {
    await expect(page.getByText("Possible injection", { exact: true }).first()).toBeVisible();
  }
  if (chain.followed) await expect(page.getByRole("alert").filter({ hasText: chain.followed })).toBeVisible();

  // Back to the same moment in the replay.
  await page.getByRole("link", { name: "Back to the replay" }).click();
  await expect(page).toHaveURL(`${base()}/sessions/demo-checkout?event=${eventId}`);
  expect(problems).toEqual([]);
});

test("findings: Trace the cause opens the chain of that finding", async ({ page }) => {
  await signIn(page);
  await page.goto(`${base()}/findings?rule=injection.followed`);
  await page.getByRole("button", { name: /Agent followed instructions/ }).click();
  await page.getByRole("link", { name: "Trace the cause" }).click();
  await expect(page).toHaveURL(/\/chain\/[0-9a-f]+$/);
  await expect(page.getByRole("heading", { name: "How this happened" })).toBeVisible();
  await expect(page.getByText("Possible injection", { exact: true }).first()).toBeVisible();
});

test("replay: the header matches the API, and j, k, g, G and n move through the timeline", async ({ page }) => {
  await signIn(page);
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Sessions", exact: true }).click();
  const session = await api<Session>(page, "/api/v1/sessions/demo-fix-ci", base());
  await page.getByRole("list", { name: "Sessions" }).getByText(session.title ?? "", { exact: true }).click();
  await expect(page).toHaveURL(`${base()}/sessions/demo-fix-ci`);
  await expect(page.getByText(`${session.action_count} actions`, { exact: false })).toBeVisible();
  await expect(page.getByText(`${session.event_count} events`, { exact: false })).toBeVisible();

  const feed = page.getByRole("feed", { name: /session timeline/i });
  const articles = feed.getByRole("article");
  await expect(articles.first()).toBeVisible();
  const total = Number(await articles.first().getAttribute("aria-setsize"));
  expect(total).toBeGreaterThan(3);
  const activeAt = async () =>
    feed.evaluate((el) => el.querySelector("[role=article]:has(.ring-primary\\/40)")?.getAttribute("aria-posinset") ?? null);

  await page.locator("main").click({ position: { x: 1, y: 1 } }).catch(() => undefined);
  await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
  for (const [key, want] of [
    ["j", "1"],
    ["j", "2"],
    ["j", "3"],
    ["k", "2"],
    ["G", String(total)],
    ["g", "1"],
  ] as const) {
    await page.keyboard.press(key);
    await expect.poll(activeAt, { message: `after ${key}` }).toBe(want);
  }
  // n jumps to the next risky item: one that carries a severity badge.
  await page.keyboard.press("n");
  await expect.poll(activeAt).not.toBe("1");
  const risky = feed.locator("[role=article]:has(.ring-primary\\/40)");
  await expect(risky.getByText(/^(critical|high|medium|low|info)$/i).first()).toBeVisible();
});

test("tooltips: the info tips open on hover and on keyboard focus, and Escape closes them", async ({ page }) => {
  await signIn(page);
  const tip = page.getByRole("button", { name: "What does log integrity mean?" });
  await tip.hover();
  const tooltip = page.getByRole("tooltip");
  await expect(tooltip).toBeVisible();
  await expect(tooltip).toContainText("hash-chained, signed log");
  await expect(tip).toHaveAttribute("aria-describedby", /.+/);
  await page.mouse.move(0, 0);
  await expect(tooltip).toBeHidden();

  await tip.focus();
  await expect(tooltip).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(tooltip).toBeHidden();

  // The log badge's own title says how many records were verified.
  const verify = await api<{ ok: boolean; records: number }>(page, "/api/v1/verify", base());
  expect(verify.ok).toBe(true);
  await expect(page.getByLabel("Log integrity: Intact")).toHaveAttribute("title", new RegExp(`^${verify.records} records verified`));

  // On the Findings page, the control-tag tip.
  await page.goto(`${base()}/findings`);
  await page.getByRole("button", { name: "What are controls?" }).hover();
  await expect(page.getByRole("tooltip")).toContainText("auditor");
});

test("export: the Markdown and JSON downloads hold the session the API has", async ({ page }, info) => {
  await signIn(page);
  await page.goto(`${base()}/sessions/demo-research`);
  const session = await api<Session>(page, "/api/v1/sessions/demo-research", base());
  await expect(page.getByRole("heading", { name: session.title ?? "" })).toBeVisible();
  const exports = page.getByLabel("Export this session");

  const [md] = await Promise.all([page.waitForEvent("download"), exports.getByRole("link", { name: "Markdown" }).click()]);
  expect(md.suggestedFilename()).toMatch(/\.md$/);
  const mdFile = join(info.outputDir, "export.md");
  await md.saveAs(mdFile);
  expect(readFileSync(mdFile, "utf8")).toContain(session.title ?? "");

  const [json] = await Promise.all([page.waitForEvent("download"), exports.getByRole("link", { name: "JSON" }).click()]);
  expect(json.suggestedFilename()).toMatch(/\.json$/);
  const jsonFile = join(info.outputDir, "export.json");
  await json.saveAs(jsonFile);
  const doc = JSON.parse(readFileSync(jsonFile, "utf8")) as { redacted: boolean; session: Session; events: { id: string }[] };
  const events = await api<{ events: { id: string }[]; total: number }>(page, "/api/v1/sessions/demo-research/events", base());
  expect(doc.redacted).toBe(true);
  expect(doc.session.id).toBe("demo-research");
  expect(doc.events.map((e) => e.id)).toEqual(events.events.map((e) => e.id));
  expect(doc.events.length).toBe(session.event_count);
});

test("search: typing a query lists the API's hits, and a hit opens that event in the replay", async ({ page }) => {
  const problems = consoleProblems(page);
  await signIn(page);
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Search" }).click();
  const box = page.getByLabel("Search all sessions");
  await box.click();
  await box.pressSequentially("tool:Bash curl", { delay: 20 });
  await expect(page).toHaveURL(/\/search\?q=tool%3ABash(\+|%20)curl$/);
  const { hits } = await api<{ hits: { event_id: string; session_id: string }[]; more: boolean }>(
    page,
    `/api/v1/search?q=${encodeURIComponent("tool:Bash curl")}`,
    base(),
  );
  expect(hits.length).toBeGreaterThan(1);
  const results = page.getByRole("list", { name: "Search results" });
  await expect(results.getByRole("listitem")).toHaveCount(hits.length);
  await expect(page.getByText(new RegExp(`^${hits.length} matches$`))).toBeVisible();
  await expect(results.locator("mark").first()).toHaveText(/curl/i);

  // A malformed query says what to fix instead of failing.
  await box.fill("kind:bogus");
  await expect(page.getByRole("alert")).toContainText('unknown kind "bogus"');

  await box.fill("tool:Bash curl");
  const first = hits[0];
  await results.getByRole("link").first().click();
  await expect(page).toHaveURL(`${base()}/sessions/${first?.session_id}?event=${first?.event_id}`);
  await expect(page.getByRole("feed", { name: /session timeline/i })).toBeVisible();
  expect(problems.filter((p) => !/status of 400/.test(p))).toEqual([]);
});

test("command palette: pages, sessions and a theme toggle by mouse and keyboard", async ({ page }) => {
  await signIn(page);
  const dialog = page.getByRole("dialog", { name: "Command palette" });
  const command = dialog.getByRole("textbox", { name: "Command" });

  await page.keyboard.press("Control+k");
  await command.fill("findings");
  await dialog.getByRole("option", { name: "Go to Findings" }).click();
  await expect(page).toHaveURL(`${base()}/findings`);
  await expect(dialog).toBeHidden();

  // Arrow keys move the selection; Enter runs it.
  // (The mouse rests away from the list: hovering an option selects it.)
  await page.mouse.move(0, 0);
  await page.keyboard.press("Control+k");
  await command.fill("go to");
  const options = dialog.getByRole("option");
  await expect(options.first()).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("ArrowDown");
  await expect(options.nth(1)).toHaveAttribute("aria-selected", "true");
  const label = (await options.nth(1).textContent()) ?? "";
  await page.keyboard.press("Enter");
  await expect(dialog).toBeHidden();
  expect(label).toMatch(/^Go to /);
  await expect(page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: label.replace(/^Go to /, ""), exact: true })).toHaveAttribute(
    "aria-current",
    "page",
  );

  // Every session the API lists can be found by its title.
  const { sessions } = await api<{ sessions: Session[] }>(page, "/api/v1/sessions", base());
  const target = sessions[sessions.length - 1];
  await page.keyboard.press("Control+k");
  await command.fill(target?.title ?? "");
  await dialog.getByRole("option", { name: new RegExp(`^${(target?.title ?? "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`) }).click();
  await expect(page).toHaveURL(`${base()}/sessions/${target?.id}`);

  // The theme toggle flips the document's class.
  const dark = await page.evaluate(() => document.documentElement.classList.contains("dark"));
  await page.keyboard.press("Control+k");
  await command.fill("dark mode");
  await dialog.getByRole("option", { name: "Toggle dark mode" }).click();
  await expect.poll(() => page.evaluate(() => document.documentElement.classList.contains("dark"))).toBe(!dark);
  // Clicking outside closes it.
  await page.keyboard.press("Control+k");
  await expect(dialog).toBeVisible();
  await page.mouse.click(5, 5);
  await expect(dialog).toBeHidden();
});
