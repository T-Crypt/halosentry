/** Small inline sparkline with gradient fill and end dot. */
export function Sparkline({
  values,
  color = "#22d3ee",
  width = 120,
  height = 32,
}: {
  values: number[];
  color?: string;
  width?: number;
  height?: number;
}) {
  if (values.length < 2) return <div style={{ width, height }} />;
  const min = Math.min(...values);
  const max = Math.max(...values);
  const range = max - min || 1;
  const pts = values.map((v, i) => {
    const x = (i / (values.length - 1)) * (width - 4) + 2;
    const y = height - 4 - ((v - min) / range) * (height - 8);
    return [x, y] as const;
  });
  const line = pts.map((p, i) => `${i === 0 ? "M" : "L"}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ");
  const area = `${line} L${pts[pts.length - 1][0]},${height} L${pts[0][0]},${height} Z`;
  const last = pts[pts.length - 1];
  const id = `spark-${color.replace("#", "")}`;

  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} aria-hidden="true">
      <defs>
        <linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor={color} stopOpacity="0.28" />
          <stop offset="1" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={area} fill={`url(#${id})`} />
      <path d={line} fill="none" stroke={color} strokeWidth="1.5" strokeLinejoin="round" strokeLinecap="round" />
      <circle cx={last[0]} cy={last[1]} r="2.2" fill={color} />
    </svg>
  );
}

/** Horizontal stacked bar showing severity composition. */
export function SeverityBars({ counts }: { counts: Record<string, number> }) {
  const order = ["critical", "high", "medium", "low"] as const;
  const colors: Record<string, string> = {
    critical: "#ff4d6d",
    high: "#fb923c",
    medium: "#f5c542",
    low: "#38bdf8",
  };
  const total = order.reduce((s, k) => s + (counts[k] ?? 0), 0);
  if (total === 0) {
    return <div className="h-1.5 w-full rounded-full bg-panel2" />;
  }
  return (
    <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-panel2" role="img" aria-label="Severity composition">
      {order.map((k) => {
        const v = counts[k] ?? 0;
        if (v === 0) return null;
        return (
          <div
            key={k}
            style={{ width: `${(v / total) * 100}%`, backgroundColor: colors[k] }}
            title={`${k}: ${v}`}
          />
        );
      })}
    </div>
  );
}