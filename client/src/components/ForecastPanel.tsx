import type { ForecastResult } from "@shared/types";
import { useApi } from "../lib/useApi";
import { likelihoodColor, num } from "../lib/format";
import { ErrorState, Panel, PanelSkeleton } from "./ui";
import { Scrubber, useHorizonPlayer } from "./Scrubber";

const W = 640;
const H = 170;
const PAD_L = 34;
const PAD_R = 10;
const PAD_T = 12;
const PAD_B = 26;

/**
 * Projected posture decay and blast radius over the 0-72h horizon, with a
 * scrubber that moves the cursor across the projection.
 */
export function ForecastPanel() {
  const { data, loading, error, reload } = useApi<ForecastResult>("/forecast");
  const max = data?.horizon_hours ?? 72;
  const player = useHorizonPlayer(max);

  if (error) return <ErrorState message={error} onRetry={reload} />;
  if (loading || !data) return <Panel title="Projected contagion"><PanelSkeleton rows={5} /></Panel>;

  const hour = Math.min(player.hour, data.steps.length - 1);
  const step = data.steps[hour];
  const delta = Math.round((step.posture - data.baseline.posture) * 10) / 10;

  const x = (h: number) => PAD_L + (h / max) * (W - PAD_L - PAD_R);
  const yPosture = (v: number) => PAD_T + (1 - v / 100) * (H - PAD_T - PAD_B);
  const yBlast = (v: number) => PAD_T + (1 - v / Math.max(1, data.asset_count)) * (H - PAD_T - PAD_B);

  const posturePath = data.steps.map((s, i) => `${i === 0 ? "M" : "L"} ${x(s.hour).toFixed(1)} ${yPosture(s.posture).toFixed(1)}`).join(" ");
  const blastArea =
    `M ${x(0)} ${yBlast(0)} ` +
    data.steps.map((s) => `L ${x(s.hour).toFixed(1)} ${yBlast(s.expected_compromised).toFixed(1)}`).join(" ") +
    ` L ${x(max)} ${yBlast(0)} Z`;

  return (
    <Panel
      title="Projected contagion"
      subtitle="0-72h blast radius and posture decay if nothing is mitigated"
    >
      <div className="space-y-3">
        <svg viewBox={`0 0 ${W} ${H}`} className="w-full" role="img" aria-label="Projected posture decay and blast radius over 72 hours">
          {/* gridlines */}
          {[0, 25, 50, 75, 100].map((v) => (
            <g key={v}>
              <line x1={PAD_L} x2={W - PAD_R} y1={yPosture(v)} y2={yPosture(v)} stroke="#1c2634" strokeWidth="1" />
              <text x={PAD_L - 6} y={yPosture(v) + 3} textAnchor="end" fontSize="8.5" fill="#5b6a80" className="mono">
                {v}
              </text>
            </g>
          ))}
          {/* blast radius area, normalized to asset count */}
          <path d={blastArea} fill="rgba(255, 77, 109, 0.14)" stroke="#ff4d6d" strokeWidth="1.4" strokeOpacity="0.85" />
          {/* posture decay */}
          <path d={posturePath} fill="none" stroke="#22d3ee" strokeWidth="2" strokeLinejoin="round" />
          {/* cursor */}
          <line x1={x(hour)} x2={x(hour)} y1={PAD_T - 4} y2={H - PAD_B} stroke="#e6edf6" strokeWidth="1" strokeOpacity="0.55" strokeDasharray="3 3" />
          <circle cx={x(hour)} cy={yPosture(step.posture)} r="3.4" fill="#22d3ee" stroke="#0b0f15" strokeWidth="1.4" />
          <circle cx={x(hour)} cy={yBlast(step.expected_compromised)} r="3.4" fill="#ff4d6d" stroke="#0b0f15" strokeWidth="1.4" />
          {/* x labels */}
          {[0, Math.round(max / 2), max].map((h) => (
            <text key={h} x={x(h)} y={H - 8} textAnchor="middle" fontSize="8.5" fill="#5b6a80" className="mono">
              T+{h}h
            </text>
          ))}
        </svg>

        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[10px] text-faint">
          <span className="flex items-center gap-1.5">
            <span className="h-0.5 w-4 rounded bg-glow-cyan" /> Projected posture
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-4 rounded-sm bg-crit/30 ring-1 ring-crit/70" /> Expected compromised assets
          </span>
        </div>

        <Scrubber
          hour={hour}
          max={max}
          onChange={(h) => {
            player.setPlaying(false);
            player.setHour(h);
          }}
          playing={player.playing}
          onTogglePlay={() => player.setPlaying((p) => !p)}
        />

        <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-[11.5px] sm:grid-cols-4">
          <Readout
            label={`Posture T+${hour}h`}
            value={step.posture.toFixed(1)}
            sub={`${delta <= 0 ? "" : "+"}${delta.toFixed(1)} vs live`}
            color={likelihoodColor(1 - step.posture / 100)}
          />
          <Readout
            label="Likely compromised"
            value={`${step.likely_compromised} / ${data.asset_count}`}
            sub="assets at or above 50%"
            color={likelihoodColor(step.likely_compromised / Math.max(1, data.asset_count))}
          />
          <Readout label="Expected compromised" value={step.expected_compromised.toFixed(1)} sub="probability-weighted" />
          <Readout label="Projected incidents" value={num(step.projected_incidents)} sub={`baseline ${data.baseline.posture.toFixed(1)}`} />
        </dl>
      </div>
    </Panel>
  );
}

function Readout({ label, value, sub, color }: { label: string; value: string; sub: string; color?: string }) {
  return (
    <div className="flex flex-col gap-0.5 border-b border-edge/50 pb-1.5">
      <dt className="text-[10px] tracking-[0.1em] text-faint uppercase">{label}</dt>
      <dd className="mono text-[16px] font-semibold" style={{ color: color ?? "#e6edf6" }}>
        {value}
      </dd>
      <dd className="text-[10px] text-faint">{sub}</dd>
    </div>
  );
}