import { useRef, useState } from "react";
import type { IngestResult, IngestRunsResponse } from "@shared/types";
import { api } from "../api";
import { useApi } from "../lib/useApi";
import { Button, EmptyState, ErrorState, Panel, PanelSkeleton, Spinner, TextInput, toast } from "../components/ui";
import { PageContainer } from "../components/Layout";
import { useAuth } from "../auth";
import { KIND_LABEL } from "../lib/constants";
import { timeAgo } from "../lib/format";

function contentTypeFor(text: string, filename: string): string {
  const trimmed = text.trim();
  if (trimmed.startsWith("<") || filename.endsWith(".xml")) return "application/xml";
  return "application/json";
}

export function Ingest() {
  const { canWrite } = useAuth();
  const runs = useApi<IngestRunsResponse>("/ingest/runs");
  const [filename, setFilename] = useState("");
  const [text, setText] = useState("");
  const [source, setSource] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<IngestResult | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const submit = async () => {
    if (!text.trim()) return;
    setBusy(true);
    try {
      const res = await api.postRaw<IngestResult>("/ingest/scan", text, contentTypeFor(text, filename));
      setResult(res);
      toast(`Imported ${res.run.hosts_total} hosts, ${res.new_cves.length} new CVEs`, "ok");
      setFilename("");
      setText("");
      setSource("");
      if (fileRef.current) fileRef.current.value = "";
      runs.reload();
    } catch (err) {
      toast(err instanceof Error ? err.message : "Ingest failed", "err");
      runs.reload();
    } finally {
      setBusy(false);
    }
  };

  const onFile = async (file: File | undefined) => {
    if (!file) return;
    setFilename(file.name);
    setText(await file.text());
  };

  return (
    <PageContainer className="flex flex-col gap-4">
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Submit a scan" subtitle="Nmap XML (-oX) or HaloSentry JSON. Viewers can read runs; analysts and admins submit.">
          {canWrite ? (
            <div className="space-y-3">
              <div className="flex items-center gap-2">
                <input
                  ref={fileRef}
                  type="file"
                  accept=".xml,.json,text/xml,application/json"
                  className="w-full cursor-pointer rounded-lg border border-edge bg-carbon px-3 py-2 text-[12px] text-mist file:mr-3 file:rounded-md file:border file:border-edge file:bg-panel2 file:px-2.5 file:py-1 file:text-[11px] file:text-snow"
                  onChange={(e) => void onFile(e.target.files?.[0])}
                />
              </div>
              <textarea
                value={text}
                onChange={(e) => setText(e.target.value)}
                rows={9}
                spellCheck={false}
                placeholder={filename || "Or paste scan output here: nmap XML or HaloSentry JSON"}
                className="mono w-full resize-y rounded-lg border border-edge bg-carbon px-3 py-2 text-[12px] leading-relaxed text-snow placeholder:text-faint focus:border-glow-cyan/50 focus:outline-none"
              />
              <div className="flex items-center gap-2">
                <div className="flex-1">
                  <TextInput value={source} onChange={setSource} placeholder="Source label (optional), e.g. lab-scan-2026-12-23" ariaLabel="Source label" />
                </div>
                <Button variant="primary" onClick={() => void submit()} disabled={busy || !text.trim()}>
                  {busy ? <Spinner size={14} /> : "Import scan"}
                </Button>
              </div>
              <p className="text-[11px] leading-relaxed text-faint">
                Assets are matched by IP, then hostname, so incident history and analyst triage survive re-imports. New CVEs
                land open for triage; unscored findings park at medium until rescored.
              </p>
            </div>
          ) : (
            <p className="text-[12px] text-mist">Sign in as an analyst or admin to submit scans.</p>
          )}
        </Panel>

        <div className="flex flex-col gap-4">
          {result ? (
            <Panel title="Last import" subtitle={result.run.source} actions={<span className="mono text-[11px] text-faint">posture {result.posture_after}</span>}>
              <div className="grid grid-cols-3 gap-3 sm:grid-cols-6">
                <Stat label="Hosts" value={result.run.hosts_total} />
                <Stat label="New" value={result.run.hosts_new} color="#34d399" />
                <Stat label="Updated" value={result.run.hosts_updated} />
                <Stat label="Services" value={result.run.services_seen} />
                <Stat label="New CVEs" value={result.run.cves_new} color={result.run.cves_new > 0 ? "#fbbf24" : undefined} />
                <Stat label="New links" value={result.run.links_new} />
              </div>
              {result.new_assets.length > 0 && (
                <div className="mt-4">
                  <div className="mb-1.5 text-[10px] tracking-[0.12em] text-faint uppercase">New assets</div>
                  <ul className="space-y-1">
                    {result.new_assets.map((a) => (
                      <li key={a.id} className="mono flex items-center justify-between rounded-md border border-edge bg-carbon px-2.5 py-1.5 text-[11px]">
                        <span className="text-snow">{a.hostname}</span>
                        <span className="text-faint">
                          {a.ip} · {KIND_LABEL[a.kind]}
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {result.new_cves.length > 0 && (
                <div className="mt-3">
                  <div className="mb-1.5 text-[10px] tracking-[0.12em] text-faint uppercase">New CVE links</div>
                  <div className="flex flex-wrap gap-1.5">
                    {result.new_cves.map((cve) => (
                      <span key={cve} className="mono rounded-md border border-med/30 bg-med/10 px-2 py-0.5 text-[11px] text-med">
                        {cve}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </Panel>
          ) : (
            <Panel title="Last import" subtitle="No import in this session yet">
              <p className="text-[12px] text-faint">
                Submit a scan above. The result panel shows per-run counts, the new assets and the CVEs linked.
              </p>
            </Panel>
          )}

          <Panel title="Recent runs" subtitle="Newest first, last 50">
            {runs.loading ? (
              <PanelSkeleton rows={4} />
            ) : runs.error ? (
              <ErrorState message={runs.error} onRetry={runs.reload} />
            ) : runs.data && runs.data.items.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-[12px]">
                  <thead>
                    <tr className="text-[10px] tracking-[0.12em] text-faint uppercase">
                      <th className="pb-2 pr-3 font-medium">When</th>
                      <th className="pb-2 pr-3 font-medium">Source</th>
                      <th className="pb-2 pr-3 font-medium">Actor</th>
                      <th className="pb-2 pr-3 font-medium">Hosts</th>
                      <th className="pb-2 pr-3 font-medium">CVEs new</th>
                      <th className="pb-2 pr-3 font-medium">Links new</th>
                      <th className="pb-2 font-medium">Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {runs.data.items.map((run) => (
                      <tr key={run.id} className="border-t border-edge/60 align-top">
                        <td className="mono py-2 pr-3 whitespace-nowrap text-faint">{timeAgo(run.started_at)}</td>
                        <td className="py-2 pr-3 text-snow" title={run.summary}>
                          {run.source}
                          <span className="mono ml-2 text-[10px] text-faint">{run.format}</span>
                        </td>
                        <td className="py-2 pr-3 text-mist">{run.actor}</td>
                        <td className="mono py-2 pr-3 text-mist">
                          {run.hosts_total} <span className="text-faint">({run.hosts_new} new)</span>
                        </td>
                        <td className="mono py-2 pr-3 text-mist">{run.cves_new}</td>
                        <td className="mono py-2 pr-3 text-mist">{run.links_new}</td>
                        <td className="py-2">
                          {run.status === "ok" ? (
                            <span className="rounded-full border border-ok/30 bg-ok/10 px-2 py-0.5 text-[10px] font-medium tracking-wider text-ok uppercase">ok</span>
                          ) : (
                            <span className="rounded-full border border-crit/30 bg-crit/10 px-2 py-0.5 text-[10px] font-medium tracking-wider text-crit uppercase" title={run.summary}>
                              error
                            </span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState title="No runs yet" hint="Submitted scans and their per-run counters appear here." />
            )}
          </Panel>
        </div>
      </div>
    </PageContainer>
  );
}

function Stat({ label, value, color }: { label: string; value: number; color?: string }) {
  return (
    <div className="panel px-3 py-2.5">
      <div className="text-[10px] tracking-[0.12em] text-faint uppercase">{label}</div>
      <div className="mono mt-0.5 text-[18px] font-semibold" style={color ? { color } : undefined}>
        {value}
      </div>
    </div>
  );
}