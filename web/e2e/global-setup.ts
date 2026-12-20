// Starts the apps the end-to-end tests run against, each with throwaway data:
// - `helmlock up` on a copy of the synthetic transcript fixtures (the main
//   tests);
// - `helmlock up` with no agents and no data (empty states);
// - `helmlock demo` (its own synthetic sessions);
// - a team server, only when HELMLOCK_E2E_PG_URL names a Postgres database
//   it may use (CI's e2e job has one), with one admin and no data.
// The sign-in URLs are handed to the tests through the environment.
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

/** The team server's admin (synthetic; pages.e2e.ts signs in with it). */
const TEAM_ADMIN = { email: "admin@example.test", password: "e2e only, not a secret" };

/** Run `bin args`, wait for the sign-in link it prints, and return it. */
function startApp(bin: string, args: string[], env: NodeJS.ProcessEnv, children: ChildProcess[]): Promise<string> {
  const child = spawn(bin, args, { env, stdio: ["ignore", "pipe", "pipe"] });
  children.push(child);
  return new Promise<string>((ok, fail) => {
    let out = "";
    const timer = setTimeout(() => fail(new Error(`helmlock ${args[0]} printed no sign-in link:\n${out}`)), 60_000);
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
    child.on("exit", (code) => fail(new Error(`helmlock ${args[0]} exited early (${code}):\n${out}`)));
  });
}

function freePort(): Promise<number> {
  return new Promise((ok, fail) => {
    const srv = createServer();
    srv.once("error", fail);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => ok(port));
    });
  });
}

/** Set up and start a team server; returns its base URL. */
async function startTeam(bin: string, work: string, pg: string, children: ChildProcess[]): Promise<string> {
  const keyFile = join(work, "team", "master.key");
  mkdirSync(join(work, "team"), { recursive: true });
  const env = {
    ...process.env,
    HELMLOCK_DATABASE_URL: pg,
    HELMLOCK_MASTER_KEY_FILE: keyFile,
    HELMLOCK_DATA_DIR: join(work, "team", "data"),
    HELMLOCK_LOG: "warn",
  };
  const admin = (args: string[], input?: string) => {
    const r = spawnSync(bin, ["server", ...args], { env, input, encoding: "utf8" });
    if (r.status !== 0) throw new Error(`helmlock server ${args.join(" ")} failed:\n${r.stdout}${r.stderr}`);
  };
  admin(["init-key", keyFile]);
  admin(["add-org", "e2e", "--name", "E2E"]);
  admin(["add-user", "--email", TEAM_ADMIN.email, "--name", "Admin"], `${TEAM_ADMIN.password}\n`);
  admin(["add-member", "--org", "e2e", "--email", TEAM_ADMIN.email, "--role", "admin"]);
  const port = await freePort();
  const url = `http://127.0.0.1:${port}`;
  const child = spawn(bin, ["server", "run", "--listen", `127.0.0.1:${port}`, "--public-url", url], {
    env,
    stdio: ["ignore", "pipe", "pipe"],
  });
  children.push(child);
  let out = "";
  child.stdout?.on("data", (d: Buffer) => (out += d.toString()));
  child.stderr?.on("data", (d: Buffer) => (out += d.toString()));
  for (let i = 0; i < 120; i++) {
    try {
      const res = await fetch(`${url}/api/v1/me`);
      if (res.status === 401 || res.ok) return url;
    } catch {
      // not listening yet
    }
    if (child.exitCode !== null) break;
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`the team server didn't start:\n${out}`);
}

/**
 * `helmlock demo` plays its "Add Stripe checkout" session live after it
 * starts; wait until its last message is in, so specs see the whole demo.
 */
async function demoLiveSessionDone(login: string) {
  const origin = new URL(login).origin;
  const auth = await fetch(login, { redirect: "manual" });
  const cookie = (auth.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
  for (let i = 0; i < 120; i++) {
    const res = await fetch(`${origin}/api/v1/search?q=${encodeURIComponent('"merchant account is verified"')}`, { headers: { cookie } });
    if (res.ok && ((await res.json()) as { hits: unknown[] }).hits.length > 0) {
      // The last line (session cost) follows the message.
      await new Promise((r) => setTimeout(r, 3000));
      return;
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error("the demo's live session never finished arriving");
}

export default async function globalSetup() {
  const repo = fileURLToPath(new URL("../..", import.meta.url));
  const bin =
    process.env.HELMLOCK_BIN ??
    join(process.env.CARGO_TARGET_DIR ?? join(repo, "target"), "debug", process.platform === "win32" ? "helmlock.exe" : "helmlock");
  const work = mkdtempSync(join(tmpdir(), "helmlock-e2e-"));
  const children: ChildProcess[] = [];

  // Never read the machine's own agents: every agent directory is in `work`.
  const isolated = (name: string): NodeJS.ProcessEnv => {
    const home = join(work, name, "home");
    mkdirSync(home, { recursive: true });
    // `helmlock demo` keeps its data in the temp dir: a private one, so two
    // runs on one machine don't replace each other's demo data.
    mkdirSync(join(work, name, "tmp"), { recursive: true });
    return {
      ...process.env,
      TMPDIR: join(work, name, "tmp"),
      HOME: home,
      USERPROFILE: home,
      HELMLOCK_DATA_DIR: join(work, name, "data"),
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
  };

  const main = isolated("main");
  const claudeDir = main.HELMLOCK_CLAUDE_DIR ?? "";
  cpSync(join(repo, "crates/ingest/tests/fixtures/projects"), join(claudeDir, "projects"), { recursive: true });
  const url = await startApp(bin, ["up", "--port", "0", "--no-open", "--no-otlp"], main, children);
  process.env.HELMLOCK_E2E_LOGIN = url;
  process.env.HELMLOCK_E2E_BASE = url.replace(/\/auth\?.*$/, "");
  process.env.HELMLOCK_E2E_PROJECTS = join(claudeDir, "projects");

  process.env.HELMLOCK_E2E_EMPTY_LOGIN = await startApp(
    bin,
    ["up", "--port", "0", "--no-open", "--no-otlp"],
    isolated("empty"),
    children,
  );
  process.env.HELMLOCK_E2E_DEMO_LOGIN = await startApp(bin, ["demo", "--port", "0", "--no-open"], isolated("demo"), children);
  await demoLiveSessionDone(process.env.HELMLOCK_E2E_DEMO_LOGIN);

  const pg = process.env.HELMLOCK_E2E_PG_URL;
  if (pg) process.env.HELMLOCK_E2E_TEAM_BASE = await startTeam(bin, work, pg, children);

  return async () => {
    for (const c of children) c.kill();
    rmSync(work, { recursive: true, force: true });
  };
}
