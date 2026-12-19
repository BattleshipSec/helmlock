// Evidence files in a real browser, offline (tests/e2e/helpers/
// evidence-make-bundles.sh builds them from synthetic data with the real
// `helmlock` binary):
// - crates/verify/verify.html checks a good, a tampered and a re-signed
//   bundle, with and without an expected key, and shows the right verdict;
// - a session's HTML export renders from file:// with the network blocked,
//   makes no request, runs none of the transcript's markup and shows no
//   secret.
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { expect, test, type BrowserContext, type Page } from "@playwright/test";

const repo = fileURLToPath(new URL("../..", import.meta.url));
let dir = "";

test.beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "helmlock-evidence-"));
  const r = spawnSync("bash", [join(repo, "tests/e2e/helpers/evidence-make-bundles.sh"), dir], {
    encoding: "utf8",
    env: { ...process.env, HELMLOCK_BIN: process.env.HELMLOCK_BIN ?? "" },
  });
  if (r.status !== 0) throw new Error(`making the bundles failed:\n${r.stdout}${r.stderr}`);
});

test.afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

const file = (name: string) => join(dir, name);
const text = (name: string) => readFileSync(file(name), "utf8").trim();

/**
 * Block every request that isn't the page's own file, and collect what was
 * attempted, CSP violations, console errors and page errors.
 */
async function offline(context: BrowserContext, page: Page): Promise<string[]> {
  const problems: string[] = [];
  await context.setOffline(true);
  await context.route("**/*", (route) => {
    const url = route.request().url();
    if (url.startsWith("file:")) return route.continue();
    problems.push(`request: ${url}`);
    return route.abort();
  });
  page.on("request", (r) => {
    if (!r.url().startsWith("file:") && !r.url().startsWith("data:")) problems.push(`request: ${r.url()}`);
  });
  page.on("console", (m) => {
    if (m.type() === "error") problems.push(`console: ${m.text()}`);
  });
  page.on("pageerror", (e) => problems.push(`page error: ${e.message}`));
  await page.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (e) => {
      (window as unknown as { __csp: string[] }).__csp ??= [];
      (window as unknown as { __csp: string[] }).__csp.push(`${e.violatedDirective} ${e.blockedURI}`);
    });
  });
  return problems;
}

async function cspViolations(page: Page): Promise<string[]> {
  return page.evaluate(() => (window as unknown as { __csp?: string[] }).__csp ?? []);
}

/** Load a bundle into verify.html (with an optional expected key) and return the verdict. */
async function verifyInPage(page: Page, bundle: string, expected?: string) {
  await page.goto(pathToFileURL(join(repo, "crates/verify/verify.html")).href);
  await expect(page.locator("#result")).toHaveText("No bundle checked yet.");
  if (expected) await page.locator("#expect").fill(expected);
  await page.locator("#file").setInputFiles(file(bundle));
  const result = page.locator("#result");
  await expect(result).toHaveClass(/^(ok|bad)$/);
  return { cls: (await result.getAttribute("class")) ?? "", text: (await result.textContent()) ?? "" };
}

test.describe("verify.html", () => {
  test("a good bundle: self-attested without a key, pinned with the right one, refused with a wrong one", async ({
    context,
    page,
  }) => {
    const problems = await offline(context, page);
    const keyId = text("key-id.txt");

    let r = await verifyInPage(page, "good.json");
    expect(r.cls).toBe("ok");
    expect(r.text).toMatch(/^VERIFIED: ledger records 1\.\.\d+/);
    expect(r.text).toContain("1 receipts (1 signed)");
    expect(r.text).toContain("Self-attested");
    expect(r.text).toContain(`Signed by device key ${keyId}`);

    r = await verifyInPage(page, "good.json", keyId);
    expect(r.cls).toBe("ok");
    expect(r.text).toContain(`Signed by the expected key ${keyId}`);
    expect(r.text).not.toContain("Self-attested");

    r = await verifyInPage(page, "good.json", "0123456789abcdef");
    expect(r.cls).toBe("bad");
    expect(r.text).toBe(`NOT VERIFIED: the bundle was signed by key ${keyId}, not the expected key`);

    expect(await cspViolations(page)).toEqual([]);
    expect(problems).toEqual([]);
  });

  test("a tampered bundle fails; re-signed by another key it is only self-attested, and fails against the expected key", async ({
    context,
    page,
  }) => {
    const problems = await offline(context, page);
    const keyId = text("key-id.txt");
    const attacker = text("attacker-id.txt");
    expect(attacker).toMatch(/^[0-9a-f]{16}$/);
    expect(attacker).not.toBe(keyId);

    let r = await verifyInPage(page, "tampered.json");
    expect(r.cls).toBe("bad");
    expect(r.text).toBe("NOT VERIFIED: the `events` section was changed after signing");

    r = await verifyInPage(page, "resigned.json");
    expect(r.cls).toBe("ok");
    expect(r.text).toContain("Self-attested");
    expect(r.text).toContain(`Signed by device key ${attacker}`);
    expect(r.text).not.toContain(keyId);

    r = await verifyInPage(page, "resigned.json", keyId);
    expect(r.cls).toBe("bad");
    expect(r.text).toBe(`NOT VERIFIED: the bundle was signed by key ${attacker}, not the expected key`);

    expect(await cspViolations(page)).toEqual([]);
    expect(problems).toEqual([]);
  });
});

test("the HTML export renders offline, as text, without secrets", async ({ context, page }) => {
  const problems = await offline(context, page);
  await page.goto(pathToFileURL(file("export.html")).href);

  // It rendered: the timeline is there, with the transcript's markup as text.
  await expect(page.getByText("Check the config.", { exact: false }).first()).toBeVisible();
  await expect(page.getByText("<script>window.__pwned=1</script>", { exact: false }).first()).toBeVisible();
  await expect(page.getByText("# Fence breaker heading", { exact: false }).first()).toBeVisible();
  // The Markdown image is a link, never loaded.
  await expect(page.getByText("[image: pixel]").first()).toBeVisible();

  // None of it ran or loaded.
  expect(await page.evaluate(() => (window as unknown as { __pwned?: number }).__pwned)).toBeUndefined();
  const remote = await page.evaluate(() =>
    [...document.querySelectorAll("img, iframe, script[src], link, object, embed, video, audio, source")]
      .map((e) => e.outerHTML.slice(0, 200))
      .filter((h) => !/src="data:/.test(h)),
  );
  expect(remote).toEqual([]);

  // Secrets are redacted in what's shown and in the file itself.
  const body = (await page.locator("body").textContent()) ?? "";
  const raw = readFileSync(file("export.html"), "utf8");
  for (const secret of text("secrets.txt").split("\n")) {
    expect(body).not.toContain(secret);
    expect(raw).not.toContain(secret);
  }
  expect(body).toContain("[REDACTED:");

  expect(await cspViolations(page)).toEqual([]);
  expect(problems).toEqual([]);
});
