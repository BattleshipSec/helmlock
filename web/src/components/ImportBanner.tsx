import { useQuery } from "@tanstack/react-query";
import { LoaderCircle } from "lucide-react";

import { fetchImportStatus, type ImportStatus } from "@/lib/api";

const count = new Intl.NumberFormat("en-US");

/**
 * While `helmlock up` imports past sessions in the background (newest
 * first), say how far it got. Hidden when nothing imports, on errors and on
 * servers without the endpoint. The pages themselves refresh through the
 * live stream as sessions arrive.
 */
export function ImportBanner({ enabled }: { enabled: boolean }) {
  const q = useQuery({
    queryKey: ["import-status"],
    queryFn: fetchImportStatus,
    enabled,
    retry: false,
    // Poll only while an import runs; stop once it's done.
    refetchInterval: (query) => (query.state.data?.running ? 2000 : false),
  });
  if (!enabled || !q.data) return null;
  return <ImportProgressBanner status={q.data} />;
}

export function ImportProgressBanner({ status }: { status: ImportStatus }) {
  if (!status.running) return null;
  const known = status.files_total > 0;
  const pct = known ? Math.min(100, Math.round((status.files_done / status.files_total) * 100)) : 0;
  return (
    <div
      role="status"
      aria-label="Importing past sessions"
      className="flex items-center gap-3 border-b border-border bg-muted px-4 py-2 text-sm"
    >
      <LoaderCircle className="size-4 shrink-0 animate-spin text-brand motion-reduce:animate-none" aria-hidden />
      <p className="min-w-0 flex-1 truncate">
        <span className="font-medium">Importing your past sessions</span>
        {known ? `: ${count.format(status.files_done)} of ${count.format(status.files_total)}` : "…"}
        <span className="text-muted-foreground"> (newest first; pages fill in as they arrive)</span>
      </p>
      {known ? (
        <div
          className="h-1.5 w-24 shrink-0 overflow-hidden rounded-full bg-border"
          role="progressbar"
          aria-label="Import progress"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={pct}
        >
          <div className="h-full bg-brand" style={{ width: `${pct}%` }} />
        </div>
      ) : null}
    </div>
  );
}
