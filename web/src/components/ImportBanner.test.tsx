import { render, screen, waitFor } from "@testing-library/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ImportBanner, ImportProgressBanner } from "@/components/ImportBanner";
import type { ImportStatus } from "@/lib/api";
import { makeQueryClient } from "@/lib/queryClient";

const RUNNING: ImportStatus = {
  running: true,
  files_done: 1240,
  files_total: 5000,
  events: 81_000,
  started_at: 1_790_000_000_000,
  finished_at: null,
  error: null,
};

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("import banner", () => {
  it("shows how far the import got", () => {
    render(<ImportProgressBanner status={RUNNING} />);
    const banner = screen.getByRole("status", { name: "Importing past sessions" });
    expect(banner.textContent).toContain("Importing your past sessions: 1,240 of 5,000");
    expect(screen.getByRole("progressbar").getAttribute("aria-valuenow")).toBe("25");
  });

  it("is hidden once the import is done", () => {
    const { container } = render(
      <ImportProgressBanner status={{ ...RUNNING, running: false, files_done: 5000, finished_at: 1 }} />,
    );
    expect(container.textContent).toBe("");
  });

  it("disappears when the server reports the import finished", async () => {
    let status = RUNNING;
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify(status), { headers: { "Content-Type": "application/json" } })),
    );
    const client = makeQueryClient();
    render(
      <QueryClientProvider client={client}>
        <ImportBanner enabled />
      </QueryClientProvider>,
    );
    await screen.findByRole("status", { name: "Importing past sessions" });
    status = { ...RUNNING, running: false, files_done: 5000, finished_at: 2 };
    await client.invalidateQueries({ queryKey: ["import-status"] });
    await waitFor(() => expect(screen.queryByRole("status")).toBeNull());
  });

  it("stays hidden where there is no import endpoint", async () => {
    const fetchMock = vi.fn(async () => new Response("{}", { status: 404 }));
    vi.stubGlobal("fetch", fetchMock);
    const { container } = render(
      <QueryClientProvider client={makeQueryClient()}>
        <ImportBanner enabled />
      </QueryClientProvider>,
    );
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    expect(container.textContent).toBe("");
  });
});
