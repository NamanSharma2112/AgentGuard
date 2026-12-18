import type { TrendPoint } from "@/types/api";

const series = [
  { key: "critical", label: "Critical", color: "var(--color-sev-critical)" },
  { key: "high", label: "High", color: "var(--color-sev-high)" },
  { key: "medium", label: "Medium", color: "#c89b1e" },
  { key: "low_info", label: "Low / info", color: "#8fb3cf" },
] as const;

/** Findings reported by the latest completed scan of each day, stacked by severity. */
export function TrendChart({ points, height = 160 }: { points: TrendPoint[]; height?: number }) {
  if (!points.length) {
    return <div className="grid h-40 place-items-center text-[13px] text-muted">No completed scans in this period.</div>;
  }
  const totals = points.map((p) => p.critical + p.high + p.medium + p.low_info);
  const max = Math.max(1, ...totals);
  const w = 100 / points.length;
  return (
    <figure>
      <svg viewBox={`0 0 100 ${height}`} preserveAspectRatio="none" className="w-full" style={{ height }} role="img" aria-label="Findings per day by severity">
        {[0.25, 0.5, 0.75].map((f) => <line key={f} x1="0" x2="100" y1={height * f} y2={height * f} stroke="var(--color-line)" strokeWidth="0.3" vectorEffect="non-scaling-stroke" />)}
        {points.map((p, i) => {
          let y = height;
          return (
            <g key={p.day}>
              <title>{`${new Date(p.day).toLocaleDateString("en", { month: "short", day: "numeric" })}: ${totals[i]} findings, ${p.scans} scans${p.failed ? `, ${p.failed} failed` : ""}`}</title>
              {series.map((s) => {
                const v = p[s.key];
                if (!v) return null;
                const h = (v / max) * (height - 4);
                y -= h;
                return <rect key={s.key} x={i * w + w * 0.18} width={w * 0.64} y={y} height={h} fill={s.color} />;
              })}
              {p.failed > 0 && totals[i] === 0 && <rect x={i * w + w * 0.18} width={w * 0.64} y={height - 3} height={3} fill="var(--color-bad)" />}
            </g>
          );
        })}
      </svg>
      <div className="mt-2 flex justify-between text-[11px] text-muted tabular">
        <span>{new Date(points[0].day).toLocaleDateString("en", { month: "short", day: "numeric" })}</span>
        <span>peak {max}</span>
        <span>{new Date(points[points.length - 1].day).toLocaleDateString("en", { month: "short", day: "numeric" })}</span>
      </div>
      <figcaption className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-ink-2">
        {series.map((s) => (
          <span key={s.key} className="inline-flex items-center gap-1.5"><span className="size-2.5 rounded-sm" style={{ background: s.color }} aria-hidden />{s.label}</span>
        ))}
      </figcaption>
    </figure>
  );
}
