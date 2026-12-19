/** The helm mark (docs/assets/brand/helmlock-mark.svg), in the brand colors. */
export function Logo({ className }: { className?: string }) {
  const spokes: [number, number, number, number][] = [
    [10, 60, 110, 60],
    [60, 10, 60, 110],
    [24.6, 24.6, 95.4, 95.4],
    [95.4, 24.6, 24.6, 95.4],
  ];
  const knobs: [number, number][] = [
    [110, 60],
    [10, 60],
    [60, 110],
    [60, 10],
    [95.4, 95.4],
    [24.6, 24.6],
    [95.4, 24.6],
    [24.6, 95.4],
  ];
  return (
    <svg viewBox="0 0 120 120" aria-hidden="true" className={className}>
      <g className="stroke-brand" strokeWidth="5" strokeLinecap="round">
        {spokes.map(([x1, y1, x2, y2]) => (
          <line key={`${x1}-${y1}`} x1={x1} y1={y1} x2={x2} y2={y2} />
        ))}
      </g>
      <circle cx="60" cy="60" r="34" fill="none" className="stroke-brand" strokeWidth="7" />
      <g className="fill-brand">
        {knobs.map(([cx, cy]) => (
          <circle key={`${cx}-${cy}`} cx={cx} cy={cy} r="5.5" />
        ))}
        <circle cx="60" cy="60" r="17" />
      </g>
      <circle cx="60" cy="56" r="5" className="fill-brand-ink" />
      <path d="M57 58 L55 70 H65 L63 58 Z" className="fill-brand-ink" />
    </svg>
  );
}
