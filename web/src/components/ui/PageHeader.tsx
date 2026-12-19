import type { ReactNode } from "react";

/** The one page-title pattern: title, optional one-line description, actions on the right. */
export function PageHeader({
  title,
  description,
  actions,
  children,
}: {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  /** Extra content under the title row (filters, meta). */
  children?: ReactNode;
}) {
  return (
    <header className="space-y-3">
      <div className="flex flex-wrap items-start gap-x-6 gap-y-3">
        <div className="min-w-0 flex-1">
          <h1 className="font-display text-page font-semibold tracking-[-0.03em]">{title}</h1>
          {description ? <p className="mt-1 max-w-2xl text-sm text-muted-foreground">{description}</p> : null}
        </div>
        {actions ? <div className="flex max-w-full shrink-0 flex-wrap items-center gap-2">{actions}</div> : null}
      </div>
      {children}
    </header>
  );
}

/** Standard page body: scrolls, centered, generous whitespace. */
export function PageBody({
  children,
  width = "default",
  region,
}: {
  children: ReactNode;
  width?: "default" | "narrow" | "wide";
  /**
   * Names the scrolling area and makes it focusable, for pages with nothing
   * else to focus, so keyboard users can still scroll them.
   */
  region?: string;
}) {
  return (
    <div
      className="min-h-0 flex-1 overflow-auto"
      {...(region ? { role: "region", "aria-label": region, tabIndex: 0 } : {})}
    >
      <div
        className={
          "mx-auto w-full space-y-8 px-4 py-6 sm:px-6 sm:py-8 " +
          (width === "narrow" ? "max-w-3xl" : width === "wide" ? "max-w-7xl" : "max-w-6xl")
        }
      >
        {children}
      </div>
    </div>
  );
}
