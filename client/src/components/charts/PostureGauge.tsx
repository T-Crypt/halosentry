import { useCountUp } from "../useCountUp";
import { Delta } from "../ui";

/**
 * Posture gauge: 240-degree arc with gradient stroke, tick marks and
 * contributing factors. Pure SVG, no chart library.
 */
export function PostureGauge({
  score,
  grade,
  delta,
  factors,
  trend,
}: {
  score: number;
  grade: string;
  delta: number;
  factors: { label: string; points: number }[];
  trend: number[];
}) {
  const display = useCountUp(score, 1100, 1);
  const W = 260;
  const H = 168;
  const cx = W / 2;
  const cy = 128;
  const r = 96;
  const startAngle = Math.PI * (210 / 180);
  const endAngle = Math.PI * (390 / 180);
  const frac = Math.max(0, Math.min(1, score / 100));

  const arcPath = (from: number, to: number, radius: number) => {
    const x1 = cx + Math.cos(from) * radius;
    const y1 = cy + Math.sin(from) * radius;
    const x2 = cx + Math.cos(to) * radius;
    const y2 = cy + Math.sin(to) * radius;
    const large = to - from > Math.PI ? 1 : 0;
    return `M ${x1} ${y1} A ${radius} ${radius} 0 ${large} 1 ${x2} ${y2}`;
  };

  const valueAngle = startAngle + (endAngle - startAngle) * frac;
  const gaugeColor = score >= 80 ? "#34d399" : score >= 65 ? "#22d3ee" : score >= 50 ? "#fbbf24" : "#ff4d6d";

  return (
    <div className="flex flex-col items-center">
      <div className="mx-auto w-full max-w-72">
      <svg width="100%" viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`Security posture ${score} out of 100, ${grade}`}>
        <defs>
          <linearGradient id="gauge-grad" x1="0" y1="1" x2="1" y2="0">
            <stop offset="0" stopColor="#22d3ee" />
            <stop offset="0.6" stopColor="#5b9dff" />
            <stop offset="1" stopColor="#a78bfa" />
          </linearGradient>
          <filter id="gauge-glow" x="-40%" y="-40%" width="180%" height="180%">
            <feGaussianBlur stdDeviation="4" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        {/* Track */}
        <path d={arcPath(startAngle, endAngle, r)} stroke="#1d2636" strokeWidth="12" fill="none" strokeLinecap="round" />
        {/* Ticks */}
        {Array.from({ length: 21 }, (_, i) => {
          const a = startAngle + ((endAngle - startAngle) * i) / 20;
          const inner = r - 10;
          const outer = i % 5 === 0 ? r - 17 : r - 14;
          return (
            <line
              key={i}
              x1={cx + Math.cos(a) * inner}
              y1={cy + Math.sin(a) * inner}
              x2={cx + Math.cos(a) * outer}
              y2={cy + Math.sin(a) * outer}
              stroke={i / 20 <= frac ? "#3b4a63" : "#232e42"}
              strokeWidth={i % 5 === 0 ? 1.6 : 1}
            />
          );
        })}
        {/* Value arc */}
        <path
          d={arcPath(startAngle, Math.max(valueAngle, startAngle + 0.001), r)}
          stroke="url(#gauge-grad)"
          strokeWidth="12"
          fill="none"
          strokeLinecap="round"
          filter="url(#gauge-glow)"
          style={{ transition: "d 600ms ease" }}
        />
        {/* Needle tip dot */}
        <circle cx={cx + Math.cos(valueAngle) * r} cy={cy + Math.sin(valueAngle) * r} r="4.5" fill={gaugeColor} filter="url(#gauge-glow)" />

        <text x={cx} y={cy - 26} textAnchor="middle" className="mono" fontSize="34" fontWeight="600" fill="#e6edf6">
          {display}
        </text>
        <text x={cx} y={cy - 8} textAnchor="middle" fontSize="10" fill="#5c6a7e" letterSpacing="2">
          / 100
        </text>
        <text x={cx} y={cy + 22} textAnchor="middle" fontSize="13" fontWeight="600" fill={gaugeColor} letterSpacing="1.5">
          {grade.toUpperCase()}
        </text>
      </svg>
      </div>

      <div className="mt-1 flex items-center gap-2 text-[11px] text-faint">
        <span>vs 7 days ago</span>
        <Delta value={delta} />
      </div>

      {/* 30d posture trend */}
      {trend.length > 1 && <MiniTrend values={trend} />}

      <div className="mt-3 w-full space-y-2">
        <div className="text-[10px] font-medium tracking-[0.14em] text-faint uppercase">Score contributions</div>
        {factors.map((f) => (
          <div key={f.label} className="flex items-center gap-2">
            <span className="w-44 truncate text-[11px] text-mist">{f.label}</span>
            <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-panel2">
              <div
                className="h-full rounded-full"
                style={{
                  width: `${Math.min(100, (Math.abs(f.points) / 24) * 100)}%`,
                  background: "linear-gradient(90deg, #ff4d6d88, #ff4d6d)",
                }}
              />
            </div>
            <span className="mono w-12 text-right text-[11px] text-crit">{f.points.toFixed(1)}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

function MiniTrend({ values }: { values: number[] }) {
  const W = 220;
  const H = 36;
  const min = Math.min(...values) - 2;
  const max = Math.max(...values) + 2;
  const pts = values.map((v, i) => {
    const x = (i / (values.length - 1)) * W;
    const y = H - ((v - min) / (max - min)) * H;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  return (
    <div className="mt-3 w-full">
      <div className="mb-1 flex items-center justify-between text-[10px] text-faint">
        <span className="tracking-[0.14em] uppercase">30-day posture trend</span>
        <span className="mono">
          {values[0].toFixed(0)} → {values[values.length - 1].toFixed(0)}
        </span>
      </div>
      <svg width="100%" viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" aria-hidden="true">
        <defs>
          <linearGradient id="mini-fill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0" stopColor="#22d3ee" stopOpacity="0.3" />
            <stop offset="1" stopColor="#22d3ee" stopOpacity="0" />
          </linearGradient>
        </defs>
        <polygon points={`0,${H} ${pts.join(" ")} ${W},${H}`} fill="url(#mini-fill)" />
        <polyline points={pts.join(" ")} fill="none" stroke="#22d3ee" strokeWidth="1.5" strokeLinejoin="round" />
      </svg>
    </div>
  );
}