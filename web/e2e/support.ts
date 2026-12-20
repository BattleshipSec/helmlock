// Shared helpers for the user-journey specs (`*.e2e.ts`): start a private
// `helmlock up` on throwaway data, write synthetic transcript lines, run the
// installed hook command, and read the API with the browser's own sign-in.
// Synthetic data only: every id, path and domain here is made up.
import { spawn, type ChildProcess } from "node:child_process";
import { appendFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { expect, type APIRequestContext, type Page } from "@playwright/test";

export const REPO = fileURLToPath(new URL("../..", import.meta.url));

/** The helmlock binary (the same one global-setup.ts uses). */
export function helmlockBin(): string {
  return (
    process.env.HELMLOCK_BIN ??
    join(process.env.CARGO_TARGET_DIR ?? join(REPO, "target"), "debug", process.platform === "win32" ? "helmlock.exe" : "helmlock")
  );
}

/** An environment in which helmlock only sees agent folders under `root`. */
export function isolatedEnv(root: string): NodeJS.ProcessEnv {
  const home = join(root, "home");
  mkdirSync(join(home, ".claude", "projects"), { recursive: true });
  mkdirSync(join(root, "tmp"), { recursive: true });
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    TMPDIR: join(root, "tmp"),
    HELMLOCK_DATA_DIR: join(root, "data"),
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
  delete env.HELMLOCK_DATABASE_URL;
  delete env.HELMLOCK_SERVER_URL;
  return env;
}

export interface App {
  root: string;
  env: NodeJS.ProcessEnv;
  login: string;
  base: string;
  /** Claude Code's projects folder that this app watches. */
  projects: string;
  dataDir: string;
  /** Everything `helmlock up` printed so far. */
  output: () => string;
  stop: () => Promise<void>;
}

/** Wait for `child` to print a sign-in link and return it. */
function signInLink(child: ChildProcess, what: string, out: { text: string }): Promise<string> {
  return new Promise<string>((ok, fail) => {
    const timer = setTimeout(() => fail(new Error(`${what} printed no sign-in link:\n${out.text}`)), 60_000);
    const onData = (d: Buffer) => {
      out.text += d.toString();
      const m = out.text.match(/http:\/\/127\.0\.0\.1:\d+\/auth\?t=[0-9a-f]+/);
      if (m) {
        clearTimeout(timer);
        ok(m[0]);
      }
    };
    child.stdout?.on("data", onData);
    child.stderr?.on("data", onData);
    child.on("exit", (code) => fail(new Error(`${what} exited early (${code}):\n${out.text}`)));
  });
}

/**
 * Start a private `helmlock up` on fresh data. `prepare` runs first, with the
 * app's environment, to install hooks or set a policy.
 */
export async function startUp(prepare?: (env: NodeJS.ProcessEnv, root: string) => Promise<void> | void): Promise<App> {
  const root = mkdtempSync(join(tmpdir(), "helmlock-ui-"));
  const env = isolatedEnv(root);
  if (prepare) await prepare(env, root);
  const child = spawn(helmlockBin(), ["up", "--port", "0", "--no-open", "--no-otlp"], { env, stdio: ["ignore", "pipe", "pipe"] });
  const out = { text: "" };
  const login = await signInLink(child, "helmlock up", out);
  return {
    root,
    env,
    login,
    base: login.replace(/\/auth\?.*$/, ""),
    projects: join(env.HELMLOCK_CLAUDE_DIR ?? "", "projects"),
    dataDir: env.HELMLOCK_DATA_DIR ?? "",
    output: () => out.text,
    stop: async () => {
      if (child.exitCode === null) {
        const exited = new Promise((r) => child.once("exit", r));
        child.kill();
        await exited;
      }
      rmSync(root, { recursive: true, force: true });
    },
  };
}

/** Run helmlock to completion; returns its exit code and output. */
export function runHelmlock(
  args: string[],
  env: NodeJS.ProcessEnv,
  input?: string,
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return runCommand(helmlockBin(), args, env, input);
}

export function runCommand(
  bin: string,
  args: string[],
  env: NodeJS.ProcessEnv,
  input?: string,
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((ok, fail) => {
    const child = spawn(bin, args, { env, stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d: Buffer) => (stdout += d.toString()));
    child.stderr.on("data", (d: Buffer) => (stderr += d.toString()));
    child.on("error", fail);
    child.on("exit", (code) => ok({ code, stdout, stderr }));
    child.stdin.end(input ?? "");
  });
}

/**
 * The command Claude Code would run for `event`, read from the settings file
 * `helmlock install` wrote, split into the binary and its arguments.
 */
export function installedHook(env: NodeJS.ProcessEnv, event: string): { bin: string; args: string[]; timeout: number } {
  const settings = JSON.parse(readFileSync(join(env.HELMLOCK_CLAUDE_DIR ?? "", "settings.json"), "utf8")) as {
    hooks: Record<string, { hooks: { command: string; timeout: number }[] }[]>;
  };
  const hook = settings.hooks[event]?.[0]?.hooks[0];
  if (!hook) throw new Error(`no ${event} hook installed`);
  // `"<bin>" hook --data-dir "<dir>" [--pre-timeout N]`: quoted words, no escapes.
  const words = [...hook.command.matchAll(/"([^"]*)"|(\S+)/g)].map((m) => m[1] ?? m[2] ?? "");
  const [bin, ...args] = words;
  return { bin: bin ?? "", args, timeout: hook.timeout };
}

/** Pipe one hook payload into the installed hook command, as the agent would. */
export function runHook(
  env: NodeJS.ProcessEnv,
  event: string,
  payload: Record<string, unknown>,
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  const { bin, args } = installedHook(env, event);
  return runCommand(bin, args, env, JSON.stringify({ hook_event_name: event, ...payload }));
}

/** Builds a synthetic Claude Code transcript, appended line by line. */
export class Transcript {
  readonly file: string;
  private n = 0;
  private t: number;

  constructor(
    projects: string,
    readonly session: string,
    readonly cwd = "/tmp/demo",
    start = Date.now() - 60_000,
  ) {
    this.file = join(projects, "-tmp-demo", `${session}.jsonl`);
    mkdirSync(dirname(this.file), { recursive: true });
    this.t = start;
  }

  private base(type: string) {
    this.n += 1;
    this.t += 1000;
    return {
      type,
      uuid: `${this.session}-${this.n}`,
      sessionId: this.session,
      timestamp: new Date(this.t).toISOString(),
      cwd: this.cwd,
    };
  }

  private write(lines: unknown[]) {
    appendFileSync(this.file, lines.map((l) => JSON.stringify(l)).join("\n") + "\n");
  }

  title(text: string) {
    this.write([{ type: "ai-title", aiTitle: text, sessionId: this.session }]);
  }

  prompt(text: string) {
    this.write([{ ...this.base("user"), message: { role: "user", content: text } }]);
  }

  reply(text: string) {
    this.write([
      {
        ...this.base("assistant"),
        message: { id: `msg-${this.session}-${this.n}`, role: "assistant", model: "claude-test", content: [{ type: "text", text }] },
      },
    ]);
  }

  /** A Bash call and its result. */
  bash(command: string, output: string) {
    const id = `toolu-${this.session}-${this.n + 1}`;
    const call = {
      ...this.base("assistant"),
      message: {
        id: `msg-${this.session}-${this.n}`,
        role: "assistant",
        model: "claude-test",
        content: [{ type: "tool_use", id, name: "Bash", input: { command } }],
      },
    };
    const result = {
      ...this.base("user"),
      message: { role: "user", content: [{ type: "tool_result", tool_use_id: id, content: output, is_error: false }] },
      toolUseResult: { stdout: output, stderr: "", interrupted: false },
    };
    this.write([call, result]);
  }
}

/** The JSON of an API path, read with the page's sign-in cookie. */
export async function api<T>(page: Page | APIRequestContext, path: string, base: string): Promise<T> {
  const request = "request" in page ? page.request : page;
  const res = await request.get(`${base}${path}`);
  expect(res.status(), `GET ${path}`).toBe(200);
  return (await res.json()) as T;
}

/** Console errors and uncaught page errors (CSP violations log as errors). */
export function consoleProblems(page: Page): string[] {
  const problems: string[] = [];
  page.on("console", (m) => {
    if (m.type() === "error") problems.push(m.text());
  });
  page.on("pageerror", (e) => problems.push(e.message));
  return problems;
}

/**
 * Mark the document, so a later check can tell that the page was updated in
 * place and never reloaded.
 */
export async function markNoReload(page: Page) {
  await page.evaluate(() => ((window as unknown as { __helmlockE2e?: string }).__helmlockE2e = "same-page"));
}

export async function expectNoReload(page: Page) {
  expect(await page.evaluate(() => (window as unknown as { __helmlockE2e?: string }).__helmlockE2e)).toBe("same-page");
}
