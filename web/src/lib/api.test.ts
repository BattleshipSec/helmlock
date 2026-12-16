import { afterEach, describe, expect, it, vi } from "vitest";

import { fetchMode } from "./api";

function respond(status: number, body: unknown) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } })),
  );
}

describe("fetchMode", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("recognizes the local app's answer", async () => {
    respond(200, { mode: "local" });
    expect(await fetchMode()).toEqual({ mode: "local" });
  });

  it("still treats a 404 from an older local app as local", async () => {
    respond(404, { error: "not found" });
    expect(await fetchMode()).toEqual({ mode: "local" });
  });

  it("returns the signed-in account on a team server", async () => {
    const me = { user: { id: "u_1", email: "dev@example.test", display_name: "Dev" }, orgs: [], org: null };
    respond(200, me);
    expect(await fetchMode()).toEqual({ mode: "team", me });
  });

  it("returns a signed-out team server on 401", async () => {
    respond(401, { error: "unauthorized" });
    expect(await fetchMode()).toEqual({ mode: "team", me: null });
  });
});
