import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import type { IncidentSummary } from "@shared/types";
import { useApi } from "../lib/useApi";
import { EmptyState, ErrorState, Panel, PanelSkeleton, Pagination, Select, SeverityPill, TextInput, useDebounced } from "../components/ui";
import { INCIDENT_STATUS_COLOR, INCIDENT_STATUS_LABEL } from "../lib/constants";
import { timeAgo } from "../lib/format";
import { PageContainer } from "../components/Layout";

interface IncidentListResponse {
  items: IncidentSummary[];
  total: number;
}

const PAGE_SIZE = 8;

export function Incidents() {
  const [params, setParams] = useSearchParams();
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState(params.get("status") ?? "all");
  const [severity, setSeverity] = useState("all");
  const [offset, setOffset] = useState(0);
  const debounced = useDebounced(query, 250);

  const listPath = useMemo(() => {
    const sp = new URLSearchParams();
    if (debounced) sp.set("q", debounced);
    if (status !== "all") sp.set("status", status);
    if (severity !== "all") sp.set("severity", severity);
    sp.set("limit", String(PAGE_SIZE));
    sp.set("offset", String(offset));
    return `/incidents?${sp.toString()}`;
  }, [debounced, status, severity, offset]);

  const list = useApi<IncidentListResponse>(listPath);

  return (
    <PageContainer className="flex flex-col gap-4">
      <div className="panel flex flex-wrap items-center gap-3 px-4 py-3">
        <div className="min-w-52 flex-1">
          <TextInput value={query} onChange={(v) => { setQuery(v); setOffset(0); }} placeholder="Search incidents..." ariaLabel="Search incidents" />
        </div>
        <Select
          value={status}
          onChange={(v) => {
            setStatus(v);
            setOffset(0);
            if (v === "all") params.delete("status");
            else params.set("status", v);
            setParams(params, { replace: true });
          }}
          ariaLabel="Filter by status"
          options={[
            { value: "all", label: "All statuses" },
            ...(["new", "triaged", "investigating", "contained", "resolved"] as const).map((s) => ({
              value: s,
              label: INCIDENT_STATUS_LABEL[s],
            })),
          ]}
        />
        <Select
          value={severity}
          onChange={(v) => { setSeverity(v); setOffset(0); }}
          ariaLabel="Filter by severity"
          options={[
            { value: "all", label: "All severities" },
            { value: "critical", label: "Critical" },
            { value: "high", label: "High" },
            { value: "medium", label: "Medium" },
            { value: "low", label: "Low" },
          ]}
        />
        <span className="mono text-[11px] text-faint">{list.data ? `${list.data.total} records` : "…"}</span>
      </div>

      <Panel bodyClassName="p-0">
        {list.error && <ErrorState message={list.error} onRetry={list.reload} />}
        {list.loading && !list.data && <PanelSkeleton rows={8} />}
        {list.data && list.data.items.length === 0 && (
          <EmptyState title="No incidents match" hint="All quiet here, or the filters are too narrow." />
        )}
        {list.data && list.data.items.length > 0 && (
          <ul className="divide-y divide-edge/60">
            {list.data.items.map((inc) => (
              <li key={inc.id}>
                <Link to={`/incidents/${inc.id}`} className="row-hover flex items-center gap-3 px-4 py-3">
                  <span
                    className="h-8 w-1 shrink-0 rounded-full"
                    style={{ backgroundColor: INCIDENT_STATUS_COLOR[inc.status] }}
                    aria-hidden="true"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <SeverityPill severity={inc.severity} size="xs" />
                      <span className="truncate text-[13px] font-medium text-snow">{inc.title}</span>
                    </div>
                    <div className="mt-0.5 flex flex-wrap items-center gap-x-2 text-[10.5px] text-faint">
                      <span className="mono">INC-{String(inc.id).padStart(4, "0")}</span>
                      {inc.threat_name && <span className="truncate">· {inc.threat_name}</span>}
                      <span>· {inc.asset_count} assets</span>
                      {inc.assignee && <span>· assigned to {inc.assignee}</span>}
                    </div>
                  </div>
                  <div className="shrink-0 text-right">
                    <div
                      className="rounded-full border px-2 py-0.5 text-[10px] font-medium tracking-wider uppercase"
                      style={{
                        color: INCIDENT_STATUS_COLOR[inc.status],
                        borderColor: `${INCIDENT_STATUS_COLOR[inc.status]}44`,
                        backgroundColor: `${INCIDENT_STATUS_COLOR[inc.status]}12`,
                      }}
                    >
                      {INCIDENT_STATUS_LABEL[inc.status]}
                    </div>
                    <div className="mono mt-1 text-[10px] text-faint">updated {timeAgo(inc.updated_at)}</div>
                  </div>
                </Link>
              </li>
            ))}
          </ul>
        )}
        {list.data && (
          <Pagination total={list.data.total} limit={PAGE_SIZE} offset={offset} onChange={setOffset} />
        )}
      </Panel>
    </PageContainer>
  );
}