// Two-series line chart for sandbox comparisons: baseline against scenario.
// Plain SVG, deterministic scaling, no dependencies.

export function CompareChart({
  base,
  scen,
  baseLabel,
  scenLabel,
  baseColor = "#22d3ee",
  scenColor = "#ff4d6d",
  height = 180,
}: {
  base: number[];
  scen: number[];
  baseLabel: string;
  scenLabel: string;
  baseColor?: string;
  scenColor?: string;
  height?: number;
}) {
  const width = 640;
  const padL = 34;
  const padR = 10;
  const padT = 10;
  const padB = 20;
  const all = [...base, ...scen];
  const maxV = Math.max(1, ...all);
  const minV = Math.min(0, ...all);
  const span = maxV - minV || 1;
  const n = Math.max(base.length, scen.length);
  const x = (i: number) => padL + (i / Math.max(1, n - 1)) * (width - padL - padR);
  const y = (v: number) => padT + (1 - (v - minV) / span) * (height - padT - padB);
  const line = (series: number[]) => series.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(" ");

  const gridVals = [minV, minV + span / 2, maxV];
  const hours = base.length - 1;

  return (
    <div className="min-w-0">
      <svg viewBox={`0 0 ${width} ${height}`} className="w-full" role="img" aria-label={`${baseLabel} versus ${scenLabel}`}>
        {gridVals.map((v) => (
          <g key={v}>
            <line x1={padL} x2={width - padR} y1={y(v)} y2={y(v)} stroke="#1e293b" strokeDasharray="3 4" />
            <text x={padL - 5} y={y(v) + 3} textAnchor="end" fontSize={9} fill="#64748b">
              {v >= 100 ? Math.round(v) : v.toFixed(1)}
            </text>
          </g>
        ))}
        <polyline points={line(base)} fill="none" stroke={baseColor} strokeWidth={1.6} />
        <polyline points={line(scen)} fill="none" stroke={scenColor} strokeWidth={1.8} />
        <circle cx={x(n - 1)} cy={y(base[n - 1] ?? 0)} r={2.6} fill={baseColor} />
        <circle cx={x(n - 1)} cy={y(scen[n - 1] ?? 0)} r={2.6} fill={scenColor} />
        <text x={padL} y={height - 6} fontSize={9} fill="#64748b">
          T+0h
        </text>
        <text x={width - padR} y={height - 6} fontSize={9} fill="#64748b" textAnchor="end">
          T+{hours}h
        </text>
      </svg>
      <div className="mt-1 flex flex-wrap items-center gap-4 text-[11px] text-mist">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-0.5 w-4" style={{ background: baseColor }} /> {baseLabel}
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-0.5 w-4" style={{ background: scenColor }} /> {scenLabel}
        </span>
      </div>
    </div>
  );
}