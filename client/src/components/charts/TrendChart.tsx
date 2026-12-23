import { useMemo, useRef, useState } from "react";
import type { DailyMetric } from "@shared/types";
import { shortDate } from "../../lib/format";

/** 90-day incident and event trend chart with hover readout. */
export function TrendChart({ data }: { data: DailyMetric[] }) {
  const ref = useRef<HTMLDivElement>(null);
  const [hover, setHover] = useState<number | null>(null);

  const W = 900;
  const H = 230;
  const PAD = { l: 30, r: 30, t: 14, b: 22 };
  const iw = W - PAD.l - PAD.r;
  const ih = H - PAD.t - PAD.b;

  const { maxEvents, maxInc, newPath, resPath, eventsArea, posturePath } = useMemo(() => {
    const n = data.length;
    const maxEvents = Math.max(10, ...data.map((d) => d.events_total)) * 1.1;
    const maxInc = Math.max(3, ...data.map((d) => Math.max(d.incidents_new, d.incidents_resolved))) * 1.3;
    const x = (i: number) => PAD.l + (i / (n - 1)) * iw;
    const yEvents = (v: number) => PAD.t + ih - (v / maxEvents) * ih;
    const yInc = (v: number) => PAD.t + ih - (v / maxInc) * ih;
    const yPosture = (v: number) => PAD.t + ih - (v / 100) * ih;

    const line = (vals: number[], y: (v: number) => number) =>
      vals.map((v, i) => `${i === 0 ? "M" : "L"}${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(" ");

    const newPath = line(data.map((d) => d.incidents_new), yInc);
    const resPath = line(data.map((d) => d.incidents_resolved), yInc);
    const posturePath = line(data.map((d) => d.posture), yPosture);
    const eventsArea = `${line(data.map((d) => d.events_total), yEvents)} L${x(n - 1)},${PAD.t + ih} L${PAD.l},${PAD.t + ih} Z`;
    return { maxEvents, maxInc, newPath, resPath, eventsArea, posturePath };
  }, [data, iw, ih]);

  const onMove = (e: React.MouseEvent) => {
    const rect = ref.current?.getBoundingClientRect();
    if (!rect) return;
    const x = ((e.clientX - rect.left) / rect.width) * W;
    const i = Math.round(((x - PAD.l) / iw) * (data.length - 1));
    setHover(Math.max(0, Math.min(data.length - 1, i)));
  };

  const xFor = (i: number) => PAD.l + (i / (data.length - 1)) * iw;

  return (
    <div className="relative" ref={ref}>
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full" onMouseMove={onMove} onMouseLeave={() => setHover(null)} role="img" aria-label="90 day incident trend">
        <defs>
          <linearGradient id="trend-events" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0" stopColor="#5b9dff" stopOpacity="0.18" />
            <stop offset="1" stopColor="#5b9dff" stopOpacity="0.02" />
          </linearGradient>
        </defs>

        {/* horizontal grid */}
        {[0, 0.5, 1].map((f) => {
          const y = PAD.t + ih * (1 - f);
          return (
            <g key={f}>
              <line x1={PAD.l} y1={y} x2={W - PAD.r} y2={y} stroke="#1d2636" strokeWidth="1" strokeDasharray={f === 0 ? "" : "3 5"} />
              <text x={PAD.l - 5} y={y + 3} textAnchor="end" fontSize="9" fill="#5c6a7e" className="mono">
                {Math.round(maxInc * f)}
              </text>
              <text x={W - PAD.r + 5} y={y + 3} fontSize="9" fill="#5c6a7e" className="mono">
                {Math.round(maxEvents * f)}
              </text>
            </g>
          );
        })}

        {/* events volume backdrop */}
        <path d={eventsArea} fill="url(#trend-events)" />
        <path d={eventsArea.replace(/ L[\d.]+,[\d.]+ L[\d.]+,[\d.]+ Z$/, "")} fill="none" stroke="#5b9dff" strokeWidth="1" opacity="0.35" />

        {/* posture reference line */}
        <path d={posturePath} fill="none" stroke="#8b98ab" strokeWidth="1" strokeDasharray="4 4" opacity="0.5" />

        {/* incident lines */}
        <path d={newPath} fill="none" stroke="#a78bfa" strokeWidth="1.8" strokeLinejoin="round" />
        <path d={resPath} fill="none" stroke="#34d399" strokeWidth="1.8" strokeLinejoin="round" />

        {/* x labels */}
        {data.map((d, i) =>
          i % 15 === 0 ? (
            <text key={i} x={xFor(i)} y={H - 6} textAnchor="middle" fontSize="9" fill="#5c6a7e" className="mono">
              {shortDate(d.date)}
            </text>
          ) : null,
        )}

        {hover !== null && (
          <g>
            <line x1={xFor(hover)} y1={PAD.t} x2={xFor(hover)} y2={PAD.t + ih} stroke="#8b98ab" strokeWidth="1" strokeDasharray="3 3" />
            <circle cx={xFor(hover)} cy={PAD.t + ih - (data[hover].incidents_new / maxInc) * ih} r="3" fill="#a78bfa" stroke="#0b0f15" strokeWidth="1.5" />
            <circle cx={xFor(hover)} cy={PAD.t + ih - (data[hover].incidents_resolved / maxInc) * ih} r="3" fill="#34d399" stroke="#0b0f15" strokeWidth="1.5" />
          </g>
        )}
      </svg>

      {hover !== null && (
        <div
          className="panel pointer-events-none absolute z-10 min-w-44 px-3 py-2 text-[11px]"
          style={{ left: `calc(${(xFor(hover) / W) * 100}% + ${xFor(hover) > W / 2 ? -190 : 12}px)`, top: 8 }}
        >
          <div className="mb-1.5 mono text-[10px] text-faint">{data[hover].date}</div>
          <Row color="#a78bfa" label="New incidents" value={data[hover].incidents_new} />
          <Row color="#34d399" label="Resolved" value={data[hover].incidents_resolved} />
          <Row color="#8b98ab" label="Open" value={data[hover].incidents_open} />
          <Row color="#5b9dff" label="Events (blocked)" value={`${data[hover].events_total} (${data[hover].events_blocked})`} />
          <Row color="#e6edf6" label="Posture" value={data[hover].posture.toFixed(1)} />
        </div>
      )}

      <div className="mt-1 flex flex-wrap items-center gap-4 px-1">
        <Legend color="#a78bfa" label="New incidents" />
        <Legend color="#34d399" label="Resolved" />
        <Legend color="#5b9dff" label="Event volume" dashed />
        <Legend color="#8b98ab" label="Posture (right)" dashed />
      </div>
    </div>
  );
}

function Row({ color, label, value }: { color: string; label: string; value: string | number }) {
  return (
    <div className="flex items-center justify-between gap-4 py-px">
      <span className="flex items-center gap-1.5 text-mist">
        <span className="size-1.5 rounded-full" style={{ backgroundColor: color }} />
        {label}
      </span>
      <span className="mono text-snow">{value}</span>
    </div>
  );
}

function Legend({ color, label, dashed }: { color: string; label: string; dashed?: boolean }) {
  return (
    <span className="flex items-center gap-1.5 text-[10px] text-faint">
      <span className="h-0.5 w-4 rounded-full" style={{ backgroundColor: color, opacity: dashed ? 0.6 : 1, backgroundImage: dashed ? `repeating-linear-gradient(90deg, ${color} 0 3px, transparent 3px 6px)` : undefined }} />
      {label}
    </span>
  );
}