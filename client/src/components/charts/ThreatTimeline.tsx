import { useMemo, useRef, useState } from "react";
import type { TimelineBucket } from "@shared/types";
import { SEVERITY_COLOR } from "../../lib/constants";
import { shortTime } from "../../lib/format";

const SERIES = [
  { key: "critical", label: "Critical", color: SEVERITY_COLOR.critical },
  { key: "high", label: "High", color: SEVERITY_COLOR.high },
  { key: "medium", label: "Medium", color: SEVERITY_COLOR.medium },
  { key: "low", label: "Low", color: SEVERITY_COLOR.low },
] as const;

/** Stacked area chart of security event volume by severity over 48 hours. */
export function ThreatTimeline({ data }: { data: TimelineBucket[] }) {
  const ref = useRef<HTMLDivElement>(null);
  const [hover, setHover] = useState<number | null>(null);

  const W = 900;
  const H = 240;
  const PAD = { l: 34, r: 10, t: 12, b: 22 };
  const iw = W - PAD.l - PAD.r;
  const ih = H - PAD.t - PAD.b;

  const { stacks, maxY, paths } = useMemo(() => {
    const n = data.length;
    const totals = data.map((d) => d.critical + d.high + d.medium + d.low);
    const maxY = Math.max(4, ...totals) * 1.15;
    // cumulative bottom-up
    let cum = new Array<number>(n).fill(0);
    const paths: { key: string; color: string; d: string; area: string }[] = [];
    const stacks: number[][] = [];
    for (const s of SERIES) {
      const top = cum.map((c, i) => c + data[i][s.key]);
      stacks.push(top);
      const topPts = top.map((v, i) => [PAD.l + (i / (n - 1)) * iw, PAD.t + ih - (v / maxY) * ih]);
      const botPts = cum.map((v, i) => [PAD.l + (i / (n - 1)) * iw, PAD.t + ih - (v / maxY) * ih]).reverse();
      const line = topPts.map((p, i) => `${i === 0 ? "M" : "L"}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ");
      const area = `${line} ${botPts.map((p) => `L${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ")} Z`;
      paths.push({ key: s.key, color: s.color, d: line, area });
      cum = top;
    }
    return { stacks, maxY, paths };
  }, [data, iw, ih]);

  const xFor = (i: number) => PAD.l + (i / (data.length - 1)) * iw;
  const yFor = (v: number) => PAD.t + ih - (v / maxY) * ih;

  const onMove = (e: React.MouseEvent) => {
    const rect = ref.current?.getBoundingClientRect();
    if (!rect) return;
    const x = ((e.clientX - rect.left) / rect.width) * W;
    const i = Math.round(((x - PAD.l) / iw) * (data.length - 1));
    setHover(Math.max(0, Math.min(data.length - 1, i)));
  };

  const gridLines = 4;

  return (
    <div className="relative" ref={ref}>
      <svg
        viewBox={`0 0 ${W} ${H}`}
        className="w-full"
        onMouseMove={onMove}
        onMouseLeave={() => setHover(null)}
        role="img"
        aria-label="Threat activity timeline, 48 hours, stacked by severity"
      >
        <defs>
          {SERIES.map((s) => (
            <linearGradient key={s.key} id={`tl-${s.key}`} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0" stopColor={s.color} stopOpacity="0.4" />
              <stop offset="1" stopColor={s.color} stopOpacity="0.06" />
            </linearGradient>
          ))}
        </defs>

        {/* grid */}
        {Array.from({ length: gridLines + 1 }, (_, i) => {
          const v = (maxY / gridLines) * i;
          const y = yFor(v);
          return (
            <g key={i}>
              <line x1={PAD.l} y1={y} x2={W - PAD.r} y2={y} stroke="#1d2636" strokeWidth="1" strokeDasharray={i === 0 ? "" : "3 5"} />
              <text x={PAD.l - 6} y={y + 3} textAnchor="end" fontSize="9" fill="#5c6a7e" className="mono">
                {Math.round(v)}
              </text>
            </g>
          );
        })}

        {/* areas */}
        {paths.map((p) => (
          <path key={`a-${p.key}`} d={p.area} fill={`url(#tl-${p.key})`} />
        ))}
        {paths.map((p) => (
          <path key={`l-${p.key}`} d={p.d} fill="none" stroke={p.color} strokeWidth="1.4" strokeLinejoin="round" opacity="0.9" />
        ))}

        {/* x labels every 6 hours */}
        {data.map((d, i) =>
          i % 6 === 0 ? (
            <text key={i} x={xFor(i)} y={H - 6} textAnchor="middle" fontSize="9" fill="#5c6a7e" className="mono">
              {shortTime(d.hour)}
            </text>
          ) : null,
        )}

        {/* hover crosshair */}
        {hover !== null && (
          <g>
            <line x1={xFor(hover)} y1={PAD.t} x2={xFor(hover)} y2={PAD.t + ih} stroke="#8b98ab" strokeWidth="1" strokeDasharray="3 3" />
            {SERIES.map((s, si) => (
              <circle key={s.key} cx={xFor(hover)} cy={yFor(stacks[si][hover])} r="3" fill={s.color} stroke="#0b0f15" strokeWidth="1.5" />
            ))}
          </g>
        )}
      </svg>

      {hover !== null && (
        <div
          className="panel pointer-events-none absolute z-10 min-w-40 px-3 py-2 text-[11px]"
          style={{
            left: `calc(${(xFor(hover) / W) * 100}% + ${xFor(hover) > W / 2 ? -170 : 12}px)`,
            top: 8,
          }}
        >
          <div className="mb-1.5 mono text-[10px] text-faint">{new Date(data[hover].hour).toUTCString().slice(17, 22)} UTC</div>
          {SERIES.map((s) => (
            <div key={s.key} className="flex items-center justify-between gap-4 py-px">
              <span className="flex items-center gap-1.5 text-mist">
                <span className="size-1.5 rounded-full" style={{ backgroundColor: s.color }} />
                {s.label}
              </span>
              <span className="mono text-snow">{data[hover][s.key]}</span>
            </div>
          ))}
          <div className="mt-1 flex items-center justify-between gap-4 border-t border-edge pt-1">
            <span className="text-faint">Total</span>
            <span className="mono font-semibold text-snow">
              {data[hover].critical + data[hover].high + data[hover].medium + data[hover].low}
            </span>
          </div>
        </div>
      )}

      {/* legend */}
      <div className="mt-1 flex flex-wrap items-center gap-4 px-1">
        {SERIES.map((s) => (
          <span key={s.key} className="flex items-center gap-1.5 text-[10px] text-faint">
            <span className="h-0.5 w-4 rounded-full" style={{ backgroundColor: s.color }} />
            {s.label}
          </span>
        ))}
      </div>
    </div>
  );
}