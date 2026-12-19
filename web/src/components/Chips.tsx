import type { ReactNode } from "react";

import { Switch } from "@/components/ui/Switch";
import type { Severity } from "@/lib/api";
import { useControlTags } from "@/lib/controlTags";
import { controlLabel } from "@/lib/risk";
import { cn } from "@/lib/utils";

export function Chip({
  children,
  tone = "muted",
  title,
  className,
}: {
  children: ReactNode;
  tone?: "muted" | "ok" | "error" | "accent";
  title?: string;
  className?: string;
}) {
  return (
    <span
      title={title}
      className={cn(
        "inline-flex h-5 shrink-0 items-center gap-1 rounded-[5px] border px-1.5 font-mono text-[10.5px] leading-none font-medium whitespace-nowrap",
        tone === "muted" && "border-border bg-muted text-muted-foreground",
        tone === "ok" && "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
        tone === "error" && "border-destructive/30 bg-destructive/10 text-destructive",
        tone === "accent" && "border-primary/30 bg-primary/10 text-primary",
        className,
      )}
    >
      {children}
    </span>
  );
}

const RISK_CLASS: Record<Exclude<Severity, "none">, string> = {
  critical: "border-risk-critical/40 bg-risk-critical/15 text-risk-critical-ink",
  high: "border-risk-high/40 bg-risk-high/15 text-risk-high-ink",
  medium: "border-risk-medium/40 bg-risk-medium/15 text-risk-medium-ink",
  low: "border-risk-low/40 bg-risk-low/15 text-risk-low-ink",
  info: "border-risk-info/40 bg-risk-info/15 text-risk-info-ink",
};

/** Risk severity badge. Renders nothing for `none`. */
export function RiskBadge({ severity, count }: { severity: Severity; count?: number }) {
  if (severity === "none") return null;
  return (
    <span
      className={cn(
        "inline-flex h-5 items-center gap-1 rounded-[5px] border px-1.5 font-mono text-[10.5px] font-bold uppercase tracking-[0.05em]",
        RISK_CLASS[severity],
      )}
    >
      {severity}
      {count != null && count > 1 ? <span className="font-normal">×{count}</span> : null}
    </span>
  );
}


/**
 * Control references a finding is evidence for. Wording: "relevant to", never
 * "violation". Hidden unless the "Control tags" setting is on (always shown
 * in the HTML export).
 */
export function ControlTags({ controls }: { controls?: string[] | null }) {
  const { show } = useControlTags();
  if (!show || !controls?.length) return null;
  return (
    <span className="inline-flex flex-wrap gap-1" aria-label="Relevant controls">
      {controls.map((c) => (
        <span
          key={c}
          title={`Evidence relevant to ${controlLabel(c)}. helmlock doesn't determine compliance; an auditor does.`}
          className="rounded border px-1 py-px font-mono text-[10px] text-muted-foreground"
        >
          {controlLabel(c)}
        </span>
      ))}
    </span>
  );
}

/** "heuristic" label, with the detector's confidence when there is one. */
export function HeuristicChip({ confidence }: { confidence?: string | null }) {
  return (
    <Chip title="Pattern-based guess; it can misfire.">
      {confidence ? `heuristic · ${confidence} confidence` : "heuristic"}
    </Chip>
  );
}

/** The "Control tags" setting (SOC 2, OWASP, ATLAS chips on findings). */
export function ControlTagsToggle({ className }: { className?: string }) {
  const { show, setShow } = useControlTags();
  if (!setShow) return null;
  return <Switch checked={show} onChange={setShow} label="Control tags" className={cn("text-[11px]", className)} />;
}
