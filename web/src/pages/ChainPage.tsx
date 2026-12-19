import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, ChevronDown, ChevronRight, Route } from "lucide-react";

import { ControlTags, HeuristicChip, RiskBadge } from "@/components/Chips";
import { Link } from "@/components/Link";
import { Loading, QueryError } from "@/components/QueryState";
import { eventHref, fetchChain, type AgentEvent, type ChainRelation, type ChainStep, type SeenRef } from "@/lib/api";
import { formatDateTime, plural } from "@/lib/format";
import { callSummary, isCall } from "@/lib/timeline";
import { cn } from "@/lib/utils";

const RELATION: Record<ChainRelation, { label: string; tone: string }> = {
  prompt: { label: "Prompt", tone: "border-primary/40 bg-primary/10 text-primary" },
  source: { label: "Source", tone: "border-risk-medium/40 bg-risk-medium/10 text-risk-medium-ink" },
  secret_source: { label: "Secret seen here", tone: "border-risk-critical/50 bg-risk-critical/10 text-risk-critical-ink" },
  injection: { label: "Possible injection", tone: "border-risk-high/50 bg-risk-high/10 text-risk-high-ink" },
  context: { label: "Input read", tone: "border-border bg-muted text-muted-foreground" },
  reasoning: { label: "Reasoning", tone: "border-border bg-secondary text-secondary-foreground" },
  parent: { label: "Call / launch", tone: "border-border bg-muted text-muted-foreground" },
  target: { label: "This event", tone: "border-primary/50 bg-primary/10 text-primary" },
};

/** One line describing an event. Transcript content is shown as text only. */
function summary(e: AgentEvent): string {
  if (isCall(e.kind)) return `${e.tool_name ?? e.kind}: ${callSummary(e)}`;
  const text = e.kind === "tool_result" ? (e.output?.preview ?? "") : (e.text ?? "");
  const one = text.replace(/\s+/g, " ").trim();
  const label = e.kind === "tool_result" ? `${e.tool_name ?? "Tool"} result` : e.kind.replace(/_/g, " ");
  return `${label}: ${one.length > 400 ? `${one.slice(0, 400)}…` : one}`;
}

/**
 * The causal chain of one event: what the agent had read and reasoned before
 * it, back to the prompt, with flagged outside content highlighted.
 */
export function ChainPage({ id }: { id: string }) {
  const chain = useQuery({ queryKey: ["chain", id], queryFn: () => fetchChain(id) });
  if (chain.isPending) return <Loading label="Tracing back…" />;
  if (chain.isError) return <QueryError error={chain.error} what="Causal chain" />;
  const c = chain.data;
  const injected = c.steps.some((s) => s.relation === "injection");
  return (
    <div className="min-h-0 flex-1 overflow-auto">
      <div className="mx-auto w-full max-w-3xl space-y-4 px-4 py-6">
        <header className="flex items-start gap-3">
          <Link
            to={eventHref(c.session_id, c.event_id)}
            aria-label="Back to the replay"
            className="mt-0.5 rounded-md p-1 text-muted-foreground hover:bg-muted hover:text-foreground"
          >
            <ArrowLeft className="size-4" />
          </Link>
          <div>
            <h1 className="flex items-center gap-2 font-display text-lg font-semibold tracking-[-0.02em]">
              <Route className="size-5 text-muted-foreground" /> How this happened
            </h1>
            <p className="text-sm text-muted-foreground">{c.note}</p>
          </div>
        </header>
        {c.followed ? (
          <div
            role="alert"
            className="space-y-1 rounded-lg border border-risk-critical/50 bg-risk-critical/10 px-3 py-2 text-sm"
          >
            {/* helmlock's sentence, but with names taken from hostile content: text only. */}
            <p className="font-medium break-words">{c.followed}</p>
            <p className="text-xs text-muted-foreground">
              Evidence, not proof: the user may have asked for the same thing (heuristic).
            </p>
          </div>
        ) : null}
        {injected ? (
          <p
            role={c.followed ? undefined : "alert"}
            className="rounded-lg border border-risk-high/40 bg-risk-high/5 px-3 py-2 text-sm"
          >
            Outside content read before this event looks like it tries to instruct the agent (heuristic). It's
            marked &ldquo;Possible injection&rdquo; in the chain below.
          </p>
        ) : null}
        <ol aria-label="Causal chain" className="relative space-y-3 border-l pl-5">
          {c.steps.map((s) => (
            <StepCard key={s.event.id} step={s} sessionId={c.session_id} />
          ))}
        </ol>
      </div>
    </div>
  );
}

/** The other places a secret was seen, collapsed into one line. */
function AlsoSeen({ refs, sessionId }: { refs: SeenRef[]; sessionId: string }) {
  const [open, setOpen] = useState(false);
  if (!refs.length) return null;
  return (
    <div className="mt-2 text-xs">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
        className="inline-flex items-center gap-1 rounded-md text-muted-foreground outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50"
      >
        {open ? <ChevronDown className="size-3.5" aria-hidden /> : <ChevronRight className="size-3.5" aria-hidden />}
        Also seen in {plural(refs.length, "earlier place")}
      </button>
      {open ? (
        <ul aria-label="Also seen" className="mt-1 ml-5 space-y-0.5">
          {refs.map((r) => (
            <li key={r.event_id}>
              <Link to={eventHref(r.session_id, r.event_id)} className="text-primary hover:underline">
                {r.kind.replace(/_/g, " ")} · {formatDateTime(r.ts)}
                {r.session_id !== sessionId ? " · another session" : ""}
              </Link>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

function StepCard({ step, sessionId }: { step: ChainStep; sessionId: string }) {
  const r = RELATION[step.relation];
  const e = step.event;
  return (
    <li className="relative">
      <span className="absolute top-3 -left-[25px] size-2.5 rounded-full border bg-background" aria-hidden />
      <div
        className={cn(
          "rounded-lg border p-3",
          step.relation === "target" && "ring-1 ring-primary/40",
          step.relation === "injection" && "border-risk-high/50",
          step.relation === "secret_source" && "border-risk-critical/40",
        )}
      >
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className={cn("rounded border px-1.5 py-px font-medium", r.tone)}>{r.label}</span>
          <span className="text-muted-foreground">{step.why}</span>
          <span className="ml-auto text-muted-foreground tabular-nums">{formatDateTime(e.ts)}</span>
        </div>
        <p className="mt-2 font-mono text-xs break-words whitespace-pre-wrap">{summary(e)}</p>
        {e.risks?.length ? (
          <ul className="mt-2 space-y-1" aria-label="Findings">
            {e.risks.map((t) => (
              <li key={t.rule_id} className="flex flex-wrap items-center gap-2 text-xs">
                <RiskBadge severity={t.severity} />
                <span className="font-medium">{t.title}</span>
                {t.heuristic ? <HeuristicChip confidence={t.confidence} /> : null}
                <ControlTags controls={t.controls} />
              </li>
            ))}
          </ul>
        ) : null}
        <AlsoSeen refs={step.also_seen ?? []} sessionId={sessionId} />
        <Link to={eventHref(sessionId, e.id)} className="mt-2 inline-block text-xs text-primary hover:underline">
          Open in replay
        </Link>
      </div>
    </li>
  );
}
