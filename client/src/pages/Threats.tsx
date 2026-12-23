import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import type { ActorDetail, SurfacePayload, ThreatDetail, ThreatSummary } from "@shared/types";
import { useApi } from "../lib/useApi";
import { EmptyState, ErrorState, Panel, PanelSkeleton, Select, SeverityPill, Skeleton, TextInput, useDebounced } from "../components/ui";
import { Sparkline } from "../components/charts/Sparkline";
import { timeAgo } from "../lib/format";
import { PageContainer } from "../components/Layout";

interface ThreatListResponse {
  items: ThreatSummary[];
  total: number;
}

export function Threats() {
  const [params, setParams] = useSearchParams();
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState<string>("all");
  const [status, setStatus] = useState<string>("all");
  const debounced = useDebounced(query, 250);

  const focusId = params.get("focus");
  const listPath = useMemo(() => {
    const sp = new URLSearchParams();
    if (debounced) sp.set("q", debounced);
    if (severity !== "all") sp.set("severity", severity);
    if (status !== "all") sp.set("status", status);
    sp.set("limit", "50");
    return `/threats?${sp.toString()}`;
  }, [debounced, severity, status]);

  const list = useApi<ThreatListResponse>(listPath);
  const surface = useApi<SurfacePayload>("/network/surface");

  return (
    <PageContainer className="grid grid-cols-12 gap-4">
      {/* filters */}
      <div className="panel col-span-12 flex flex-wrap items-center gap-3 px-4 py-3">
        <div className="min-w-52 flex-1">
          <TextInput value={query} onChange={setQuery} placeholder="Search threats, campaigns, actors..." ariaLabel="Search threats" />
        </div>
        <Select
          value={severity}
          onChange={setSeverity}
          ariaLabel="Filter by severity"
          options={[
            { value: "all", label: "All severities" },
            { value: "critical", label: "Critical" },
            { value: "high", label: "High" },
            { value: "medium", label: "Medium" },
            { value: "low", label: "Low" },
          ]}
        />
        <Select
          value={status}
          onChange={setStatus}
          ariaLabel="Filter by status"
          options={[
            { value: "all", label: "All statuses" },
            { value: "active", label: "Active" },
            { value: "contained", label: "Contained" },
            { value: "resolved", label: "Resolved" },
            { value: "historical", label: "Historical" },
          ]}
        />
        <span className="mono text-[11px] text-faint">
          {list.data ? `${list.data.total} records` : "…"}
        </span>
      </div>

      {/* attack surface */}
      <AttackSurface data={surface.data} loading={surface.loading} />

      {/* list */}
      <div className="col-span-12 xl:col-span-5">
        <Panel title="Threat records" subtitle="Sorted by severity, then last activity" bodyClassName="p-0">
          {list.error && <ErrorState message={list.error} onRetry={list.reload} />}
          {list.loading && !list.data && <PanelSkeleton rows={7} />}
          {list.data && list.data.items.length === 0 && (
            <EmptyState title="No threats match these filters" hint="Try clearing the search box or widening the severity filter." />
          )}
          {list.data && list.data.items.length > 0 && (
            <ul className="divide-y divide-edge/60">
              {list.data.items.map((t) => (
                <li key={t.id}>
                  <button
                    onClick={() => setParams({ focus: String(t.id) })}
                    className={`row-hover w-full px-4 py-3 text-left transition-colors ${
                      focusId === String(t.id) ? "bg-glow-cyan/8" : ""
                    }`}
                  >
                    <div className="flex items-center gap-2">
                      <SeverityPill severity={t.severity} size="xs" />
                      <span className="min-w-0 flex-1 truncate text-[12.5px] font-medium text-snow">{t.name}</span>
                      <span className="mono shrink-0 text-[10px] text-faint">{timeAgo(t.last_seen)}</span>
                    </div>
                    <div className="mt-1 flex items-center gap-2 text-[10.5px] text-faint">
                      <span className="truncate">{t.actor ? `${t.actor.name} (${t.actor.alias})` : "Unattributed"}</span>
                      <span>·</span>
                      <span className="truncate">{t.campaign}</span>
                      <span className="ml-auto shrink-0">{t.technique_count} techniques · {t.ioc_count} IOCs</span>
                    </div>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      {/* detail */}
      <div className="col-span-12 xl:col-span-7">
        <ThreatDetailPanel id={focusId ? Number(focusId) : null} />
      </div>
    </PageContainer>
  );
}

function AttackSurface({ data, loading }: { data: SurfacePayload | null | undefined; loading: boolean }) {
  if (loading || !data) {
    return (
      <div className="panel col-span-12 p-4">
        <Skeleton className="h-16 w-full" />
      </div>
    );
  }
  return (
    <div className="panel col-span-12 grid grid-cols-2 gap-4 px-4 py-3 md:grid-cols-4">
      <SurfaceStat label="Internet-facing assets" value={data.internet_facing_count} color="#5b9dff" />
      <SurfaceStat label="Exposed services" value={data.exposed_service_count} color="#fbbf24" />
      <SurfaceStat label="External links" value={data.external_links} color="#22d3ee" />
      <SurfaceStat label="VPN endpoints" value={data.vpn_endpoints} color="#a78bfa" />
    </div>
  );
}

function SurfaceStat({ label, value, color }: { label: string; value: number; color: string }) {
  return (
    <div>
      <div className="mono text-[22px] leading-none font-semibold" style={{ color }}>
        {value}
      </div>
      <div className="mt-1 text-[10px] tracking-[0.12em] text-faint uppercase">{label}</div>
    </div>
  );
}

function ThreatDetailPanel({ id }: { id: number | null }) {
  const { data, loading, error } = useApi<ThreatDetail>(id ? `/threats/${id}` : null);
  const [tab, setTab] = useState<"overview" | "iocs" | "actor">("overview");

  if (!id) {
    return (
      <Panel title="Threat detail" className="h-full">
        <EmptyState title="Select a threat record" hint="Pick a record from the list to see MITRE techniques, indicators and actor context." />
      </Panel>
    );
  }
  if (error) return <ErrorState message={error} />;
  if (loading || !data) return <PanelSkeleton rows={9} />;

  return (
    <div className="flex flex-col gap-4">
      <Panel
        title={data.name}
        subtitle={`${data.campaign} · first seen ${timeAgo(data.first_seen)} · last activity ${timeAgo(data.last_seen)}`}
        actions={<SeverityPill severity={data.severity} />}
      >
        <div className="mb-3 flex gap-1 rounded-lg border border-edge bg-carbon p-1" role="tablist">
          {(["overview", "iocs", "actor"] as const).map((t) => (
            <button
              key={t}
              role="tab"
              aria-selected={tab === t}
              onClick={() => setTab(t)}
              className={`flex-1 rounded-md px-3 py-1.5 text-[11.5px] font-medium capitalize transition-colors ${
                tab === t ? "bg-glow-cyan/12 text-glow-cyan" : "text-mist hover:text-snow"
              }`}
            >
              {t === "iocs" ? "Indicators" : t}
            </button>
          ))}
        </div>

        {tab === "overview" && (
          <div className="space-y-4">
            <p className="text-[12.5px] leading-relaxed text-mist">{data.description}</p>

            <div>
              <h4 className="mb-2 text-[10px] font-medium tracking-[0.16em] text-faint uppercase">MITRE ATT&CK techniques</h4>
              <div className="flex flex-wrap gap-1.5">
                {data.mitre_techniques.map((t) => (
                  <span key={t.id} className="rounded-md border border-glow-violet/30 bg-glow-violet/10 px-2 py-1 text-[11px]" title={`Tactic: ${t.tactic}`}>
                    <span className="mono font-semibold text-glow-violet">{t.id}</span>
                    <span className="ml-1.5 text-mist">{t.name}</span>
                  </span>
                ))}
              </div>
            </div>

            <div>
              <h4 className="mb-2 text-[10px] font-medium tracking-[0.16em] text-faint uppercase">Activity, last 30 days</h4>
              <div className="flex items-center gap-4">
                <Sparkline values={data.activity} color="#ff4d6d" width={260} height={48} />
                <div className="text-[11px] text-faint">
                  <div className="mono text-[18px] font-semibold text-snow">{data.activity.reduce((a, b) => a + b, 0)}</div>
                  <div>detections in window</div>
                </div>
              </div>
            </div>

            {data.related_incidents.length > 0 && (
              <div>
                <h4 className="mb-2 text-[10px] font-medium tracking-[0.16em] text-faint uppercase">Related incidents</h4>
                <ul className="space-y-1">
                  {data.related_incidents.map((inc) => (
                    <li key={inc.id}>
                      <a href={`/incidents/${inc.id}`} className="row-hover flex items-center gap-2 rounded-md px-2 py-1.5">
                        <SeverityPill severity={inc.severity} size="xs" />
                        <span className="min-w-0 flex-1 truncate text-[12px] text-snow">{inc.title}</span>
                        <span className="mono shrink-0 text-[10px] text-faint">{timeAgo(inc.updated_at)}</span>
                      </a>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}

        {tab === "iocs" && (
          <div className="overflow-x-auto">
            {data.indicators.length === 0 ? (
              <EmptyState title="No indicators on record" />
            ) : (
              <table className="w-full text-left text-[11.5px]">
                <thead>
                  <tr className="border-b border-edge text-[10px] tracking-wider text-faint uppercase">
                    <th className="py-2 pr-3 font-medium">Type</th>
                    <th className="py-2 pr-3 font-medium">Value</th>
                    <th className="py-2 pr-3 font-medium">Confidence</th>
                    <th className="py-2 font-medium">First seen</th>
                  </tr>
                </thead>
                <tbody>
                  {data.indicators.map((i) => (
                    <tr key={i.id} className="row-hover border-b border-edge/40">
                      <td className="py-2 pr-3">
                        <span className="rounded border border-edge2 bg-panel2 px-1.5 py-0.5 text-[9.5px] tracking-wider text-mist uppercase">{i.type}</span>
                      </td>
                      <td className="mono max-w-64 truncate py-2 pr-3 text-snow" title={i.value}>
                        {i.value}
                      </td>
                      <td className="py-2 pr-3">
                        <div className="flex items-center gap-2">
                          <div className="h-1 w-16 overflow-hidden rounded-full bg-panel2">
                            <div className="h-full rounded-full bg-glow-cyan" style={{ width: `${i.confidence}%` }} />
                          </div>
                          <span className="mono text-[10.5px] text-mist">{i.confidence}%</span>
                        </div>
                      </td>
                      <td className="py-2 text-faint">{timeAgo(i.first_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {tab === "actor" && <ActorPanel actorId={data.actor?.id ?? null} />}
      </Panel>
    </div>
  );
}

function ActorPanel({ actorId }: { actorId: number | null }) {
  const { data, loading } = useApi<ActorDetail>(actorId ? `/threats/actors/${actorId}` : null);
  if (!actorId) return <EmptyState title="Unattributed activity" hint="No threat actor is linked to this record." />;
  if (loading || !data) return <Skeleton className="h-40 w-full" />;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <div>
          <div className="font-display text-[16px] font-semibold text-snow">{data.name}</div>
          <div className="mono text-[11px] text-faint">
            alias {data.alias} · {data.origin}
          </div>
        </div>
        <span
          className={`rounded-full border px-2 py-0.5 text-[10px] font-medium tracking-wider uppercase ${
            data.active ? "border-crit/40 bg-crit/10 text-crit" : "border-edge text-faint"
          }`}
        >
          {data.active ? "Active" : "Dormant"}
        </span>
      </div>

      <div className="grid grid-cols-3 gap-3">
        <MiniStat label="Tracked threats" value={data.threat_count} />
        <MiniStat label="Active now" value={data.active_threat_count} color="#ff4d6d" />
        <MiniStat label="Indicators" value={data.indicator_count} color="#22d3ee" />
      </div>

      <div>
        <h4 className="mb-1.5 text-[10px] font-medium tracking-[0.16em] text-faint uppercase">Sophistication</h4>
        <div className="flex items-center gap-1.5">
          {Array.from({ length: 5 }, (_, i) => (
            <span key={i} className={`h-2 w-8 rounded-full ${i < data.sophistication ? "bg-glow-violet" : "bg-panel2"}`} />
          ))}
          <span className="mono ml-2 text-[11px] text-mist">{data.sophistication}/5</span>
        </div>
      </div>

      <p className="text-[12.5px] leading-relaxed text-mist">{data.description}</p>

      <div>
        <h4 className="mb-2 text-[10px] font-medium tracking-[0.16em] text-faint uppercase">Attributed campaigns</h4>
        <ul className="space-y-1">
          {data.threats.map((t) => (
            <li key={t.id} className="flex items-center gap-2 rounded-md px-2 py-1.5">
              <SeverityPill severity={t.severity} size="xs" />
              <span className="min-w-0 flex-1 truncate text-[12px] text-snow">{t.name}</span>
              <span className="mono shrink-0 text-[10px] text-faint">{timeAgo(t.last_seen)}</span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

function MiniStat({ label, value, color }: { label: string; value: number; color?: string }) {
  return (
    <div className="rounded-lg border border-edge bg-carbon px-3 py-2.5">
      <div className="mono text-[18px] leading-none font-semibold" style={{ color: color ?? "#e6edf6" }}>
        {value}
      </div>
      <div className="mt-1 text-[9.5px] tracking-[0.12em] text-faint uppercase">{label}</div>
    </div>
  );
}