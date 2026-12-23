import { useState } from "react";

const BAND_COLORS: Record<string, string> = {
  Critical: "#ff4d6d",
  High: "#fb923c",
  Medium: "#f5c542",
  Low: "#38bdf8",
};

/** Donut of asset risk distribution with hover focus. */
export function RiskDonut({ data }: { data: { band: string; count: number }[] }) {
  const [hover, setHover] = useState<string | null>(null);
  const total = data.reduce((s, d) => s + d.count, 0);
  const W = 200;
  const cx = W / 2;
  const cy = W / 2;
  const r = 74;
  const stroke = 22;
  const gap = 0.03; // radians between segments

  let angle = -Math.PI / 2;
  const segments = data.map((d) => {
    const frac = total > 0 ? d.count / total : 0;
    const sweep = Math.max(frac * Math.PI * 2 - gap, 0.01);
    const seg = { ...d, from: angle + gap / 2, to: angle + gap / 2 + sweep, frac };
    angle += frac * Math.PI * 2;
    return seg;
  });

  const arc = (from: number, to: number, radius: number) => {
    const x1 = cx + Math.cos(from) * radius;
    const y1 = cy + Math.sin(from) * radius;
    const x2 = cx + Math.cos(to) * radius;
    const y2 = cy + Math.sin(to) * radius;
    const large = to - from > Math.PI ? 1 : 0;
    return `M ${x1} ${y1} A ${radius} ${radius} 0 ${large} 1 ${x2} ${y2}`;
  };

  const focused = hover ? data.find((d) => d.band === hover) : null;

  return (
    <div className="@container">
      <div className="flex flex-col items-center gap-5 @3xl:flex-row @3xl:items-start">
        <div className="relative shrink-0">
        <svg width={W} height={W} viewBox={`0 0 ${W} ${W}`} role="img" aria-label="Risk distribution donut chart">
          {segments.map((s) => (
            <path
              key={s.band}
              d={arc(s.from, s.to, r)}
              fill="none"
              stroke={BAND_COLORS[s.band] ?? "#5b9dff"}
              strokeWidth={hover === s.band ? stroke + 5 : stroke}
              strokeLinecap="butt"
              opacity={hover && hover !== s.band ? 0.3 : 0.92}
              style={{ transition: "stroke-width 140ms ease, opacity 140ms ease", cursor: "pointer" }}
              onMouseEnter={() => setHover(s.band)}
              onMouseLeave={() => setHover(null)}
            />
          ))}
        </svg>
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
          <span className="mono text-2xl font-semibold text-snow">{focused ? focused.count : total}</span>
          <span className="text-[10px] tracking-[0.14em] text-faint uppercase">{focused ? focused.band : "Assets"}</span>
          {focused && total > 0 && (
            <span className="mono mt-0.5 text-[10px] text-mist">{Math.round((focused.count / total) * 100)}%</span>
          )}
        </div>
      </div>

      <div className="w-full min-w-0 flex-1 space-y-2 @3xl:pt-6">
        {data.map((d) => (
          <button
            key={d.band}
            className="row-hover flex w-full items-center gap-2 rounded-md px-2 py-1 text-left"
            onMouseEnter={() => setHover(d.band)}
            onMouseLeave={() => setHover(null)}
          >
            <span className="size-2 shrink-0 rounded-sm" style={{ backgroundColor: BAND_COLORS[d.band] }} />
            <span className="flex-1 truncate text-[12px] text-mist">{d.band}</span>
            <span className="mono text-[12px] text-snow">{d.count}</span>
            <span className="mono w-10 text-right text-[10px] text-faint">
              {total > 0 ? Math.round((d.count / total) * 100) : 0}%
            </span>
          </button>
        ))}
      </div>
      </div>
    </div>
  );
}