import { Link } from "react-router-dom";
import type { DashboardSummary, SecurityEvent } from "@shared/types";
import { useApi } from "../lib/useApi";
import { num, timeAgo } from "../lib/format";
import { Panel, PanelSkeleton, ErrorState, SeverityPill, Delta, Dot } from "../components/ui";
import { PostureGauge } from "../components/charts/PostureGauge";
import { ForecastPanel } from "../components/ForecastPanel";
import { ThreatTimeline } from "../components/charts/ThreatTimeline";
import { RiskDonut } from "../components/charts/RiskDonut";
import { TrendChart } from "../components/charts/TrendChart";
import { Sparkline } from "../components/charts/Sparkline";
import { useCountUp } from "../components/useCountUp";
import { PageContainer } from "../components/Layout";

export function Dashboard() {
  const { data, loading, error, reload } = useApi<DashboardSummary>("/dashboard/summary");

  if (error) return <ErrorState message={error} onRetry={reload} />;
  if (loading || !data) return <DashboardSkeleton />;

  return (
    <PageContainer className="flex flex-col gap-4">
      {/* KPI strip */}
      <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
        <Kpi
          label="Active threats"
          value={data.kpis.active_threats}
          delta={data.kpis.active_threats_delta}
          series={data.kpis.active_threats_series}
          color="#ff4d6d"
          to="/threats"
        />
        <Kpi
          label="Critical vulnerabilities"
          value={data.kpis.critical_vulns}
          delta={data.kpis.critical_vulns_delta}
          invert
          series={data.kpis.critical_vulns_series}
          color="#fb923c"
          to="/vulnerabilities"
        />
        <Kpi
          label="Endpoints online"
          value={data.kpis.endpoints_online}
          sub={`of ${data.kpis.endpoints_total} monitored`}
          series={data.kpis.endpoints_series}
          color="#34d399"
          to="/network"
        />
        <Kpi
          label="Open incidents"
          value={data.kpis.open_incidents}
          delta={data.kpis.open_incidents_delta}
          invert
          series={data.kpis.open_incidents_series}
          color="#a78bfa"
          to="/incidents"
        />
      </div>

      {/* Masonry columns keep panels at natural height and stay balanced. */}
      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-2">
        <div className="flex min-w-0 flex-col gap-4">
          <Panel title="Security posture" subtitle="Composite score, updated on every request">
            <PostureGauge
              score={data.posture.score}
              grade={data.posture.grade}
              delta={data.posture.delta_7d}
              factors={data.posture.factors}
              trend={data.posture.trend_30d}
            />
          </Panel>

          <ForecastPanel />

          <Panel
            title="Threat activity"
            subtitle="Detection volume by severity, last 48 hours"
            actions={<LiveChip />}
          >
            <ThreatTimeline data={data.timeline} />
          </Panel>

          <Panel title="Incident trends" subtitle="90 days: new vs resolved incidents, event volume, posture">
            <TrendChart data={data.trends} />
          </Panel>
        </div>

        <div className="flex min-w-0 flex-col gap-4">
          <Panel title="Risk distribution" subtitle="Assets by computed risk band">
            <RiskDonut data={data.risk_distribution} />
          </Panel>

          <Panel title="Network health">
            <NetworkHealth health={data.network_health} />
          </Panel>

          <Panel title="Top active threats" className="min-w-0">
            <ul className="divide-y divide-edge/60">
              {data.top_threats.map((t) => (
                <li key={t.id}>
                  <Link to={`/threats?focus=${t.id}`} className="row-hover flex items-center gap-3 px-1 py-2.5">
                    <SeverityPill severity={t.severity} size="xs" />
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-[12.5px] font-medium text-snow">{t.name}</div>
                      <div className="truncate text-[10.5px] text-faint">
                        {t.actor ? `${t.actor.name} (${t.actor.alias})` : "Unattributed"} · {t.campaign}
                      </div>
                    </div>
                    <span className="mono shrink-0 text-[10px] text-faint">{timeAgo(t.last_seen)}</span>
                  </Link>
                </li>
              ))}
            </ul>
          </Panel>

          <Panel title="Recent security events" bodyClassName="p-0" className="min-w-0">
            <ul className="divide-y divide-edge/60">
              {data.recent_events.slice(0, 10).map((e) => (
                <EventRow key={e.id} event={e} />
              ))}
            </ul>
          </Panel>
        </div>
      </div>
    </PageContainer>
  );
}

function Kpi({
  label,
  value,
  delta,
  sub,
  series,
  color,
  to,
  invert = false,
}: {
  label: string;
  value: number;
  delta?: number;
  sub?: string;
  series: number[];
  color: string;
  to: string;
  invert?: boolean;
}) {
  const display = useCountUp(value, 800);
  return (
    <Link to={to} className="panel panel-hover group flex flex-col gap-2 p-4">
      <div className="flex items-center justify-between gap-2">
        <span className="text-[10.5px] font-medium tracking-[0.12em] text-faint uppercase">{label}</span>
        {delta !== undefined && <Delta value={delta} invert={invert} />}
      </div>
      <div className="flex items-end justify-between gap-2">
        <div>
          <span className="mono text-[28px] leading-none font-semibold text-snow">{display}</span>
          {sub && <div className="mt-1 text-[10.5px] text-faint">{sub}</div>}
        </div>
        <Sparkline values={series.length > 1 ? series : [value, value]} color={color} width={110} height={34} />
      </div>
    </Link>
  );
}

function NetworkHealth({ health }: { health: DashboardSummary["network_health"] }) {
  const display = useCountUp(health.score, 900);
  const color = health.score >= 75 ? "#34d399" : health.score >= 50 ? "#fbbf24" : "#ff4d6d";
  return (
    <div className="space-y-3">
      <div className="flex items-center gap-3">
        <span className="mono text-[26px] leading-none font-semibold" style={{ color }}>
          {display}
        </span>
        <span className="rounded-full border px-2 py-0.5 text-[10px] font-medium tracking-wider uppercase" style={{ color, borderColor: `${color}44`, backgroundColor: `${color}12` }}>
          {health.status}
        </span>
      </div>
      <div className="h-1.5 overflow-hidden rounded-full bg-panel2">
        <div className="h-full rounded-full transition-all" style={{ width: `${health.score}%`, background: `linear-gradient(90deg, ${color}66, ${color})` }} />
      </div>
      <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-[11.5px]">
        <Stat label="Avg link utilization" value={`${Math.round(health.avg_utilization * 100)}%`} />
        <Stat label="Saturated links" value={num(health.saturated_links)} warn={health.saturated_links > 0} />
        <Stat label="Suspicious links" value={num(health.suspicious_links)} warn={health.suspicious_links > 0} />
        <Stat label="Degraded assets" value={num(health.degraded_assets)} warn={health.degraded_assets > 0} />
      </dl>
      <Link to="/network" className="inline-flex items-center gap-1 text-[11px] text-glow-cyan hover:underline">
        Open topology map
        <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round">
          <path d="M5 12h14M13 6l6 6-6 6" />
        </svg>
      </Link>
    </div>
  );
}

function Stat({ label, value, warn }: { label: string; value: string; warn?: boolean }) {
  return (
    <div className="flex items-center justify-between gap-2 border-b border-edge/50 pb-1.5">
      <dt className="text-faint">{label}</dt>
      <dd className="mono flex items-center gap-1.5 text-snow">
        {warn && <Dot color="#fbbf24" />}
        {value}
      </dd>
    </div>
  );
}

function EventRow({ event }: { event: SecurityEvent }) {
  return (
    <li className="row-hover flex items-center gap-3 px-4 py-2">
      <SeverityPill severity={event.severity} size="xs" />
      <div className="min-w-0 flex-1">
        <div className="truncate text-[12px] text-snow">{event.message}</div>
        <div className="mono truncate text-[10px] text-faint">
          {event.category} · src {event.source_ip}
          {event.dest_hostname ? ` → ${event.dest_hostname}` : ""}
          {event.count > 1 ? ` ×${event.count}` : ""}
        </div>
      </div>
      <span className="mono shrink-0 text-[10px] text-faint">{timeAgo(event.ts)}</span>
    </li>
  );
}

function LiveChip() {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-ok/25 bg-ok/10 px-2 py-0.5 text-[9.5px] font-medium tracking-wider text-ok uppercase">
      <Dot color="#34d399" pulse /> Streaming
    </span>
  );
}

function DashboardSkeleton() {
  return (
    <PageContainer className="grid grid-cols-12 gap-4" aria-busy="true">
      <div className="col-span-12 grid grid-cols-2 gap-4 xl:grid-cols-4">
        {Array.from({ length: 4 }, (_, i) => (
          <div key={i} className="panel p-4">
            <div className="skeleton mb-3 h-3 w-24" />
            <div className="skeleton h-7 w-16" />
          </div>
        ))}
      </div>
      <div className="panel col-span-12 p-4 md:col-span-5 xl:col-span-3">
        <div className="skeleton mx-auto h-40 w-40 rounded-full" />
        <div className="skeleton mt-4 h-3 w-full" />
        <div className="skeleton mt-2 h-3 w-2/3" />
      </div>
      <div className="panel col-span-12 p-4 md:col-span-7 xl:col-span-6">
        <div className="skeleton h-56 w-full" />
      </div>
      <div className="panel col-span-12 p-4 md:col-span-5 xl:col-span-3">
        <PanelSkeleton rows={5} />
      </div>
      <div className="panel col-span-12 p-4 xl:col-span-7">
        <div className="skeleton h-48 w-full" />
      </div>
      <div className="panel col-span-12 p-4 xl:col-span-5">
        <PanelSkeleton rows={6} />
      </div>
    </PageContainer>
  );
}