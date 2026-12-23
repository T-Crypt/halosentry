import { useState } from "react";
import type { NodeDetail, TopologyPayload } from "@shared/types";
import { useApi } from "../lib/useApi";
import { NetworkGraph } from "../components/NetworkGraph";
import { Drawer, ErrorState, PanelSkeleton, SeverityPill, Skeleton } from "../components/ui";
import { KIND_COLOR, KIND_LABEL, STATUS_COLOR, VULN_STATUS_COLOR, VULN_STATUS_LABEL } from "../lib/constants";
import { cvssColor, pct, timeAgo } from "../lib/format";
import { PageContainer } from "../components/Layout";

export function Network() {
  const { data, loading, error, reload } = useApi<TopologyPayload>("/network/topology");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [highlightSuspicious, setHighlightSuspicious] = useState(true);

  const suspicious = data?.links.filter((l) => l.suspicious).length ?? 0;
  const threatened = data?.nodes.filter((n) => n.threat.level !== "none").length ?? 0;

  return (
    <PageContainer className="flex h-[68vh] min-h-105 flex-col gap-3 lg:h-[calc(100vh-140px)] lg:min-h-130">
      {/* toolbar */}
      <div className="panel flex flex-wrap items-center gap-x-5 gap-y-2 px-4 py-2.5">
        <TopoStat label="Nodes" value={data ? String(data.nodes.length) : "—"} />
        <TopoStat label="Links" value={data ? String(data.links.length) : "—"} />
        <TopoStat label="Threat-flagged" value={data ? String(threatened) : "—"} color={threatened > 0 ? "#ff4d6d" : undefined} />
        <TopoStat label="Suspicious links" value={data ? String(suspicious) : "—"} color={suspicious > 0 ? "#fbbf24" : undefined} />
        <div className="ml-auto flex items-center gap-2">
          <button
            onClick={() => setHighlightSuspicious((v) => !v)}
            aria-pressed={highlightSuspicious}
            className={`flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-[11px] font-medium transition-colors ${
              highlightSuspicious ? "border-glow-amber/40 bg-glow-amber/10 text-glow-amber" : "border-edge text-mist hover:text-snow"
            }`}
          >
            <span className={`size-1.5 rounded-full ${highlightSuspicious ? "bg-glow-amber" : "bg-faint"}`} />
            Highlight suspicious
          </button>
          <span className="hidden text-[10px] text-faint lg:block">Scroll to zoom · drag to pan · double-click to fit</span>
        </div>
      </div>

      {/* graph */}
      <div className="panel relative min-h-0 flex-1 overflow-hidden">
        {error && <ErrorState message={error} onRetry={reload} />}
        {loading && !data && <PanelSkeleton rows={8} />}
        {data && (
          <NetworkGraph
            nodes={data.nodes}
            links={data.links}
            selectedId={selectedId}
            onSelect={setSelectedId}
            highlightSuspicious={highlightSuspicious}
          />
        )}
      </div>

      <NodeInspector id={selectedId} onClose={() => setSelectedId(null)} onSelect={setSelectedId} />
    </PageContainer>
  );
}

function TopoStat({ label, value, color }: { label: string; value: string; color?: string }) {
  return (
    <div className="flex items-baseline gap-2">
      <span className="mono text-[16px] font-semibold" style={{ color: color ?? "#e6edf6" }}>
        {value}
      </span>
      <span className="text-[10px] tracking-[0.12em] text-faint uppercase">{label}</span>
    </div>
  );
}

function NodeInspector({ id, onClose, onSelect }: { id: number | null; onClose: () => void; onSelect: (id: number) => void }) {
  const path = id !== null ? `/network/nodes/${id}` : null;
  const { data, loading, error } = useApi<NodeDetail>(path);

  return (
    <Drawer open={id !== null} onClose={onClose} title="Node inspector" width={420}>
      {error && <ErrorState message={error} />}
      {loading && !data && (
        <div className="space-y-3 p-4">
          <Skeleton className="h-5 w-2/3" />
          <Skeleton className="h-3 w-full" />
          <Skeleton className="h-3 w-5/6" />
          <Skeleton className="h-24 w-full" />
        </div>
      )}
      {data && (
        <div className="space-y-4 p-4">
          {/* identity */}
          <div>
            <div className="flex items-center gap-2">
              <span className="size-2.5 rounded-full" style={{ backgroundColor: KIND_COLOR[data.node.kind] }} />
              <h3 className="font-display text-[15px] font-semibold text-snow">{data.node.hostname}</h3>
            </div>
            <div className="mono mt-1 text-[11px] text-faint">
              {data.node.ip} · {KIND_LABEL[data.node.kind]} · {data.node.os}
            </div>
            <div className="mt-2 flex flex-wrap gap-1.5">
              <Tag color={STATUS_COLOR[data.node.status]}>{data.node.status}</Tag>
              <Tag color="#8b98ab">criticality {data.node.criticality}/5</Tag>
              <Tag color={data.node.risk_score >= 75 ? "#ff4d6d" : data.node.risk_score >= 50 ? "#fb923c" : "#34d399"}>
                risk {data.node.risk_score.toFixed(0)}
              </Tag>
              {data.node.internet_facing && <Tag color="#5b9dff">internet-facing</Tag>}
              {data.node.threat.level !== "none" && (
                <Tag color={data.node.threat.level === "critical" ? "#ff4d6d" : data.node.threat.level === "elevated" ? "#fb923c" : "#f5c542"}>
                  {data.node.threat.label}
                </Tag>
              )}
            </div>
            <div className="mt-2 text-[10.5px] text-faint">
              Agent {data.node.agent_version} · patch {data.node.patch_level} · last seen {timeAgo(data.node.last_seen)}
            </div>
          </div>

          {/* connections */}
          <section>
            <SectionTitle>Connections ({data.connections.length})</SectionTitle>
            <ul className="space-y-1">
              {data.connections.map((c) => (
                <li key={c.link_id}>
                  <button
                    onClick={() => onSelect(c.peer.id)}
                    className="row-hover flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left"
                  >
                    <span className="size-1.5 shrink-0 rounded-full" style={{ backgroundColor: c.suspicious ? "#fbbf24" : KIND_COLOR[c.peer.kind] }} />
                    <span className="min-w-0 flex-1 truncate text-[12px] text-snow">{c.peer.hostname}</span>
                    <span className="mono shrink-0 text-[10px] text-faint">
                      {c.kind} · {pct(c.utilization)}
                    </span>
                    {c.suspicious && <span className="shrink-0 text-[9px] font-semibold tracking-wider text-glow-amber uppercase">susp</span>}
                  </button>
                </li>
              ))}
            </ul>
          </section>

          {/* vulns */}
          <section>
            <SectionTitle>Open vulnerabilities ({data.vulns.filter((v) => v.status === "open" || v.status === "in_progress").length})</SectionTitle>
            {data.vulns.length === 0 ? (
              <p className="px-2 py-1 text-[11px] text-faint">No known vulnerabilities on this asset.</p>
            ) : (
              <ul className="space-y-1">
                {data.vulns.slice(0, 6).map((v) => (
                  <li key={v.id} className="flex items-center gap-2 rounded-md px-2 py-1.5">
                    <span className="mono text-[11px] font-semibold" style={{ color: cvssColor(v.cvss) }}>
                      {v.cvss.toFixed(1)}
                    </span>
                    <span className="mono min-w-0 flex-1 truncate text-[11px] text-snow">{v.cve}</span>
                    <span className="shrink-0 text-[10px]" style={{ color: VULN_STATUS_COLOR[v.status] }}>
                      {VULN_STATUS_LABEL[v.status]}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </section>

          {/* incidents */}
          {data.incidents.length > 0 && (
            <section>
              <SectionTitle>Incidents ({data.incidents.length})</SectionTitle>
              <ul className="space-y-1.5">
                {data.incidents.map((inc) => (
                  <li key={inc.id}>
                    <a href={`/incidents/${inc.id}`} className="row-hover block rounded-md px-2 py-1.5">
                      <div className="flex items-center gap-2">
                        <SeverityPill severity={inc.severity} size="xs" />
                        <span className="min-w-0 flex-1 truncate text-[12px] text-snow">{inc.title}</span>
                      </div>
                      <div className="mt-0.5 text-[10px] text-faint">{inc.status} · updated {timeAgo(inc.updated_at)}</div>
                    </a>
                  </li>
                ))}
              </ul>
            </section>
          )}

          {/* recent events */}
          <section>
            <SectionTitle>Recent events</SectionTitle>
            {data.events.length === 0 ? (
              <p className="px-2 py-1 text-[11px] text-faint">No recent events for this asset.</p>
            ) : (
              <ul className="space-y-1">
                {data.events.slice(0, 8).map((e) => (
                  <li key={e.id} className="rounded-md px-2 py-1.5">
                    <div className="flex items-center gap-2">
                      <SeverityPill severity={e.severity} size="xs" />
                      <span className="mono text-[10px] text-faint">{timeAgo(e.ts)}</span>
                    </div>
                    <div className="mt-0.5 truncate text-[11px] text-mist">{e.message}</div>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
      )}
    </Drawer>
  );
}

function SectionTitle({ children }: { children: React.ReactNode }) {
  return <h4 className="mb-1.5 text-[10px] font-medium tracking-[0.16em] text-faint uppercase">{children}</h4>;
}

function Tag({ children, color }: { children: React.ReactNode; color: string }) {
  return (
    <span
      className="rounded-full border px-2 py-0.5 text-[10px] font-medium"
      style={{ color, borderColor: `${color}44`, backgroundColor: `${color}12` }}
    >
      {children}
    </span>
  );
}