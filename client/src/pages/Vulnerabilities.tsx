import { useMemo, useState } from "react";
import type { VulnDetail, VulnStatus, Vulnerability, VulnSummary } from "@shared/types";
import { api } from "../api";
import { useApi } from "../lib/useApi";
import { Button, Drawer, EmptyState, ErrorState, Panel, PanelSkeleton, Pagination, Select, SeverityPill, Skeleton, TextInput, toast, useDebounced } from "../components/ui";
import { SeverityBars } from "../components/charts/Sparkline";
import { cvssColor, timeAgo } from "../lib/format";
import { KIND_LABEL, VULN_STATUS_COLOR, VULN_STATUS_LABEL } from "../lib/constants";
import { useAuth } from "../auth";
import { PageContainer } from "../components/Layout";

interface VulnListResponse {
  items: Vulnerability[];
  total: number;
}

const PAGE_SIZE = 25;

const STATUS_OPTIONS: { value: VulnStatus; label: string }[] = (["open", "in_progress", "patched", "accepted"] as VulnStatus[]).map((s) => ({
  value: s,
  label: VULN_STATUS_LABEL[s],
}));

export function Vulnerabilities() {
  const { canWrite } = useAuth();
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("all");
  const [status, setStatus] = useState("all");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [offset, setOffset] = useState(0);
  const debounced = useDebounced(query, 250);

  const listPath = useMemo(() => {
    const sp = new URLSearchParams();
    if (debounced) sp.set("q", debounced);
    if (severity !== "all") sp.set("severity", severity);
    if (status !== "all") sp.set("status", status);
    sp.set("limit", String(PAGE_SIZE));
    sp.set("offset", String(offset));
    return `/vulns?${sp.toString()}`;
  }, [debounced, severity, status, offset]);

  const list = useApi<VulnListResponse>(listPath);
  const summary = useApi<VulnSummary>("/vulns/summary");

  const s = summary.data;

  return (
    <PageContainer className="flex flex-col gap-4">
      {/* summary strip */}
      <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
        <StatCard label="Open (all severities)" value={s ? s.open : null} color="#ff4d6d" sub={s ? `mean CVSS ${s.mean_cvss_open.toFixed(1)}` : undefined} />
        <StatCard label="In progress" value={s ? s.in_progress : null} color="#fbbf24" />
        <StatCard label="Weaponized exploit open" value={s ? s.weaponized_open : null} color="#fb923c" sub="PoC or weaponized in the wild" />
        <div className="panel p-4">
          <div className="mb-2 text-[10px] tracking-[0.12em] text-faint uppercase">Open by severity</div>
          {s ? (
            <div className="space-y-1.5">
              <SeverityBars counts={s.open_by_severity} />
              <div className="flex justify-between text-[10px] text-faint">
                <span>{s.open_by_severity.critical} crit</span>
                <span>{s.open_by_severity.high} high</span>
                <span>{s.open_by_severity.medium} med</span>
                <span>{s.open_by_severity.low} low</span>
              </div>
            </div>
          ) : (
            <Skeleton className="h-8 w-full" />
          )}
        </div>
      </div>

      {/* filters */}
      <div className="panel flex flex-wrap items-center gap-3 px-4 py-3">
        <div className="min-w-52 flex-1">
          <TextInput value={query} onChange={(v) => { setQuery(v); setOffset(0); }} placeholder="Search CVE, product, description..." ariaLabel="Search vulnerabilities" />
        </div>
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
        <Select
          value={status}
          onChange={(v) => { setStatus(v); setOffset(0); }}
          ariaLabel="Filter by status"
          options={[{ value: "all", label: "All statuses" }, ...STATUS_OPTIONS]}
        />
        <span className="mono text-[11px] text-faint">{list.data ? `${list.data.total} records` : "…"}</span>
      </div>

      {/* table */}
      <Panel bodyClassName="p-0">
        {list.error && <ErrorState message={list.error} onRetry={list.reload} />}
        {list.loading && !list.data && <PanelSkeleton rows={10} />}
        {list.data && list.data.items.length === 0 && (
          <EmptyState title="No vulnerabilities match" hint="Adjust the search or filters to see more records." />
        )}
        {list.data && list.data.items.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full min-w-175 text-left text-[12px]">
              <thead className="sticky top-0 bg-panel">
                <tr className="hairline border-b border-edge text-[10px] tracking-wider text-faint uppercase">
                  <th className="px-4 py-2.5 font-medium">CVSS</th>
                  <th className="px-3 py-2.5 font-medium">CVE</th>
                  <th className="px-3 py-2.5 font-medium">Product</th>
                  <th className="px-3 py-2.5 font-medium">Severity</th>
                  <th className="px-3 py-2.5 font-medium">Exploit</th>
                  <th className="px-3 py-2.5 font-medium">Assets</th>
                  <th className="px-3 py-2.5 font-medium">Status</th>
                  <th className="px-4 py-2.5 text-right font-medium">Published</th>
                </tr>
              </thead>
              <tbody>
                {list.data.items.map((v) => (
                  <tr
                    key={v.id}
                    className="row-hover cursor-pointer border-b border-edge/40"
                    onClick={() => setSelectedId(v.id)}
                  >
                    <td className="px-4 py-2.5">
                      <div className="flex items-center gap-2">
                        <span className="mono w-8 font-semibold" style={{ color: cvssColor(v.cvss) }}>
                          {v.cvss.toFixed(1)}
                        </span>
                        <div className="h-1 w-14 overflow-hidden rounded-full bg-panel2">
                          <div className="h-full rounded-full" style={{ width: `${v.cvss * 10}%`, backgroundColor: cvssColor(v.cvss) }} />
                        </div>
                      </div>
                    </td>
                    <td className="mono px-3 py-2.5 text-glow-cyan">{v.cve}</td>
                    <td className="px-3 py-2.5 text-snow">{v.product}</td>
                    <td className="px-3 py-2.5">
                      <SeverityPill severity={v.severity} size="xs" />
                    </td>
                    <td className="px-3 py-2.5">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[9.5px] font-medium tracking-wider uppercase ${
                          v.exploit === "weaponized"
                            ? "bg-crit/15 text-crit"
                            : v.exploit === "poc"
                              ? "bg-glow-amber/15 text-glow-amber"
                              : "bg-panel2 text-faint"
                        }`}
                      >
                        {v.exploit === "none" ? "none" : v.exploit === "poc" ? "PoC" : "weaponized"}
                      </span>
                    </td>
                    <td className="mono px-3 py-2.5 text-mist">{v.affected_count ?? 0}</td>
                    <td className="px-3 py-2.5">
                      <span className="text-[11px] font-medium" style={{ color: VULN_STATUS_COLOR[v.status] }}>
                        {VULN_STATUS_LABEL[v.status]}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-right text-[11px] text-faint">{timeAgo(v.published)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {list.data && (
          <Pagination total={list.data.total} limit={PAGE_SIZE} offset={offset} onChange={setOffset} />
        )}
      </Panel>

      <VulnDrawer id={selectedId} onClose={() => setSelectedId(null)} canWrite={canWrite} onChanged={() => { list.reload(); summary.reload(); }} />
    </PageContainer>
  );
}

function StatCard({ label, value, color, sub }: { label: string; value: number | null; color: string; sub?: string }) {
  return (
    <div className="panel p-4">
      <div className="mb-1.5 text-[10px] tracking-[0.12em] text-faint uppercase">{label}</div>
      {value === null ? (
        <Skeleton className="h-7 w-14" />
      ) : (
        <div className="mono text-[26px] leading-none font-semibold" style={{ color }}>
          {value}
        </div>
      )}
      {sub && <div className="mt-1.5 text-[10.5px] text-faint">{sub}</div>}
    </div>
  );
}

function VulnDrawer({
  id,
  onClose,
  canWrite,
  onChanged,
}: {
  id: number | null;
  onClose: () => void;
  canWrite: boolean;
  onChanged: () => void;
}) {
  const { data, loading, error } = useApi<VulnDetail>(id ? `/vulns/${id}` : null);
  const [busy, setBusy] = useState(false);

  const changeStatus = async (status: VulnStatus) => {
    if (!data) return;
    setBusy(true);
    try {
      await api.patch(`/vulns/${data.id}`, { status });
      toast(`${data.cve} marked ${VULN_STATUS_LABEL[status].toLowerCase()}`);
      onChanged();
      onClose();
    } catch (err) {
      toast(err instanceof Error ? err.message : "Update failed", "err");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Drawer open={id !== null} onClose={onClose} title="Vulnerability detail" width={440}>
      {error && <ErrorState message={error} />}
      {loading && !data && (
        <div className="space-y-3 p-4">
          <Skeleton className="h-5 w-2/3" />
          <Skeleton className="h-3 w-full" />
          <Skeleton className="h-3 w-4/5" />
        </div>
      )}
      {data && (
        <div className="space-y-4 p-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <div className="mono text-[16px] font-semibold text-glow-cyan">{data.cve}</div>
              <div className="text-[12px] text-mist">{data.product}</div>
            </div>
            <div className="text-right">
              <div className="mono text-[24px] leading-none font-semibold" style={{ color: cvssColor(data.cvss) }}>
                {data.cvss.toFixed(1)}
              </div>
              <div className="mt-1 flex justify-end">
                <SeverityPill severity={data.severity} size="xs" />
              </div>
            </div>
          </div>

          <div className="flex flex-wrap gap-1.5 text-[10px]">
            <MetaTag label="exploit" value={data.exploit === "none" ? "no public exploit" : data.exploit === "poc" ? "PoC public" : "weaponized"} warn={data.exploit !== "none"} />
            <MetaTag label="patch" value={data.patch_available ? "available" : "pending vendor"} warn={!data.patch_available} />
            <MetaTag label="status" value={VULN_STATUS_LABEL[data.status]} />
            <MetaTag label="published" value={timeAgo(data.published)} />
          </div>

          <p className="text-[12.5px] leading-relaxed text-mist">{data.description}</p>

          <section>
            <h4 className="mb-1.5 text-[10px] font-medium tracking-[0.16em] text-faint uppercase">Remediation</h4>
            <p className="rounded-lg border border-edge bg-carbon px-3 py-2.5 text-[12px] leading-relaxed text-snow">{data.remediation}</p>
          </section>

          <section>
            <h4 className="mb-1.5 text-[10px] font-medium tracking-[0.16em] text-faint uppercase">
              Affected assets ({data.affected_assets.length})
            </h4>
            <ul className="space-y-1">
              {data.affected_assets.map((a) => (
                <li key={a.id} className="flex items-center gap-2 rounded-md px-2 py-1.5">
                  <span className="min-w-0 flex-1 truncate text-[12px] text-snow">{a.hostname}</span>
                  <span className="text-[10px] text-faint">{KIND_LABEL[a.kind]}</span>
                  <span className="mono text-[10px]" style={{ color: a.risk_score >= 75 ? "#ff4d6d" : a.risk_score >= 50 ? "#fb923c" : "#34d399" }}>
                    risk {a.risk_score.toFixed(0)}
                  </span>
                </li>
              ))}
            </ul>
          </section>

          {canWrite ? (
            <section className="border-t border-edge pt-3">
              <h4 className="mb-2 text-[10px] font-medium tracking-[0.16em] text-faint uppercase">Update remediation status</h4>
              <div className="flex flex-wrap gap-2">
                {STATUS_OPTIONS.filter((o) => o.value !== data.status).map((o) => (
                  <Button key={o.value} variant="ghost" disabled={busy} onClick={() => changeStatus(o.value)}>
                    Mark {o.label.toLowerCase()}
                  </Button>
                ))}
              </div>
            </section>
          ) : (
            <p className="border-t border-edge pt-3 text-[11px] text-faint">Read-only role: sign in as an analyst to change status.</p>
          )}
        </div>
      )}
    </Drawer>
  );
}

function MetaTag({ label, value, warn }: { label: string; value: string; warn?: boolean }) {
  return (
    <span className={`rounded-md border px-2 py-1 ${warn ? "border-glow-amber/30 bg-glow-amber/8 text-glow-amber" : "border-edge bg-carbon text-mist"}`}>
      <span className="text-faint">{label}: </span>
      <span className="font-medium">{value}</span>
    </span>
  );
}