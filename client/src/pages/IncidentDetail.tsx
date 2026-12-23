import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import type { IncidentDetail, IncidentStatus } from "@shared/types";
import { api } from "../api";
import { useApi } from "../lib/useApi";
import { Button, ErrorState, Panel, PanelSkeleton, Select, SeverityPill, TextInput, toast } from "../components/ui";
import { INCIDENT_STATUS_COLOR, INCIDENT_STATUS_LABEL, KIND_LABEL } from "../lib/constants";
import { bytes, dateTime, timeAgo } from "../lib/format";
import { useAuth } from "../auth";
import { PageContainer } from "../components/Layout";

const STATUS_FLOW: IncidentStatus[] = ["new", "triaged", "investigating", "contained", "resolved"];

export function IncidentDetail() {
  const { id } = useParams();
  const { canWrite, user } = useAuth();
  const { data, loading, error, reload } = useApi<IncidentDetail>(id ? `/incidents/${id}` : null);
  const [note, setNote] = useState("");
  const [action, setAction] = useState("");
  const [busy, setBusy] = useState(false);

  const changeStatus = async (status: IncidentStatus) => {
    if (!data) return;
    setBusy(true);
    try {
      await api.patch(`/incidents/${data.id}`, { status });
      toast(`Status moved to ${INCIDENT_STATUS_LABEL[status].toLowerCase()}`);
      reload();
    } catch (err) {
      toast(err instanceof Error ? err.message : "Update failed", "err");
    } finally {
      setBusy(false);
    }
  };

  const addNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!data || note.trim().length === 0) return;
    setBusy(true);
    try {
      await api.post(`/incidents/${data.id}/notes`, { body: note.trim() });
      setNote("");
      reload();
    } catch (err) {
      toast(err instanceof Error ? err.message : "Failed to add note", "err");
    } finally {
      setBusy(false);
    }
  };

  const addAction = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!data || action.trim().length < 3) return;
    setBusy(true);
    try {
      await api.post(`/incidents/${data.id}/actions`, { description: action.trim() });
      setAction("");
      reload();
    } catch (err) {
      toast(err instanceof Error ? err.message : "Failed to add action", "err");
    } finally {
      setBusy(false);
    }
  };

  const toggleAction = async (actionId: number, done: boolean) => {
    if (!data) return;
    try {
      await api.patch(`/incidents/${data.id}/actions/${actionId}`, { done: !done });
      reload();
    } catch (err) {
      toast(err instanceof Error ? err.message : "Update failed", "err");
    }
  };

  if (error) return <ErrorState message={error} onRetry={reload} />;
  if (loading || !data) return <PanelSkeleton rows={10} />;

  const doneCount = data.actions.filter((a) => a.done).length;

  return (
    <PageContainer className="grid grid-cols-12 gap-4">
      {/* main column */}
      <div className="col-span-12 flex flex-col gap-4 xl:col-span-8">
        <Panel
          title={
            <span className="flex items-center gap-2">
              <Link to="/incidents" className="text-faint transition-colors hover:text-snow" aria-label="Back to incidents">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round">
                  <path d="M19 12H5M11 18l-6-6 6-6" />
                </svg>
              </Link>
              {data.title}
            </span>
          }
          subtitle={`INC-${String(data.id).padStart(4, "0")} · opened ${dateTime(data.opened_at)} · updated ${timeAgo(data.updated_at)}`}
          actions={<SeverityPill severity={data.severity} />}
        >
          <p className="text-[12.5px] leading-relaxed text-mist">{data.description}</p>

          <div className="mt-3 flex flex-wrap items-center gap-2">
            {data.mitre_techniques.map((t) => (
              <span key={t.id} className="rounded-md border border-glow-violet/30 bg-glow-violet/10 px-2 py-1 text-[10.5px]" title={`Tactic: ${t.tactic}`}>
                <span className="mono font-semibold text-glow-violet">{t.id}</span>
                <span className="ml-1.5 text-mist">{t.name}</span>
              </span>
            ))}
            {data.threat_name && (
              <Link to={`/threats?focus=${data.id}`} className="rounded-md border border-edge bg-carbon px-2 py-1 text-[10.5px] text-mist hover:text-snow">
                linked threat: {data.threat_name}
              </Link>
            )}
          </div>
        </Panel>

        {/* timeline */}
        <Panel title="Investigation timeline" subtitle={`${data.timeline.length} entries, newest first`}>
          <ol className="relative space-y-0 border-l border-edge pl-5">
            {data.timeline.map((entry) => (
              <li key={entry.id} className="relative pb-4">
                <span
                  className="absolute top-1 -left-6 size-2.5 rounded-full border-2 border-carbon"
                  style={{ backgroundColor: TIMELINE_COLOR[entry.kind] ?? "#8b98ab" }}
                  aria-hidden="true"
                />
                <div className="flex flex-wrap items-baseline gap-x-2">
                  <span className="text-[12px] font-medium text-snow">{entry.summary}</span>
                  <span className="mono text-[10px] text-faint">{dateTime(entry.created_at)}</span>
                  <span className="rounded bg-panel2 px-1.5 py-px text-[9px] tracking-wider text-faint uppercase">{entry.kind}</span>
                </div>
                {entry.detail && entry.detail !== entry.summary && (
                  <p className="mt-1 text-[11.5px] leading-relaxed text-mist">{entry.detail}</p>
                )}
                <div className="mt-0.5 text-[10px] text-faint">by {entry.actor}</div>
              </li>
            ))}
          </ol>
        </Panel>

        {/* evidence */}
        <Panel title="Evidence records" bodyClassName="p-0">
          {data.evidence.length === 0 ? (
            <p className="px-4 py-6 text-center text-[12px] text-faint">No evidence collected yet.</p>
          ) : (
            <ul className="divide-y divide-edge/60">
              {data.evidence.map((ev) => (
                <li key={ev.id} className="flex items-center gap-3 px-4 py-2.5">
                  <span className="flex size-8 shrink-0 items-center justify-center rounded-lg border border-edge bg-carbon text-[9px] font-semibold tracking-wider text-glow-cyan uppercase">
                    {ev.kind}
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="mono truncate text-[12px] text-snow">{ev.label}</div>
                    <div className="mono truncate text-[10px] text-faint">{ev.artifact}</div>
                  </div>
                  <div className="shrink-0 text-right">
                    <div className="mono text-[11px] text-mist">{bytes(ev.size_bytes)}</div>
                    <div className="text-[10px] text-faint">{timeAgo(ev.collected_at)}</div>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      {/* side column */}
      <div className="col-span-12 flex flex-col gap-4 xl:col-span-4">
        <Panel title="Workflow">
          <div className="space-y-3">
            <div>
              <div className="mb-1.5 text-[10px] tracking-[0.14em] text-faint uppercase">Status</div>
              <Select
                value={data.status}
                onChange={(v) => changeStatus(v as IncidentStatus)}
                disabled={!canWrite || busy}
                ariaLabel="Incident status"
                options={STATUS_FLOW.map((s) => ({ value: s, label: INCIDENT_STATUS_LABEL[s] }))}
              />
              {!canWrite && <p className="mt-1.5 text-[10.5px] text-faint">Read-only role. Analysts can move incidents through the workflow.</p>}
            </div>

            <div className="flex gap-1.5" aria-hidden="true">
              {STATUS_FLOW.map((s) => {
                const idx = STATUS_FLOW.indexOf(s);
                const cur = STATUS_FLOW.indexOf(data.status);
                return (
                  <div
                    key={s}
                    className="h-1.5 flex-1 rounded-full"
                    style={{ backgroundColor: idx <= cur ? INCIDENT_STATUS_COLOR[data.status] : "#1d2636" }}
                    title={INCIDENT_STATUS_LABEL[s]}
                  />
                );
              })}
            </div>

            <div className="grid grid-cols-2 gap-2 text-[11px]">
              <div className="rounded-lg border border-edge bg-carbon px-3 py-2">
                <div className="text-faint">Assignee</div>
                <div className="mt-0.5 font-medium text-snow">{data.assignee ?? "unassigned"}</div>
              </div>
              <div className="rounded-lg border border-edge bg-carbon px-3 py-2">
                <div className="text-faint">Actions done</div>
                <div className="mono mt-0.5 font-medium text-snow">
                  {doneCount}/{data.actions.length}
                </div>
              </div>
            </div>
          </div>
        </Panel>

        <Panel title="Affected assets" bodyClassName="p-0">
          <ul className="divide-y divide-edge/60">
            {data.assets.map((a) => (
              <li key={a.id} className="flex items-center gap-2 px-4 py-2">
                <span className="min-w-0 flex-1 truncate text-[12px] text-snow">{a.hostname}</span>
                <span className="text-[10px] text-faint">{KIND_LABEL[a.kind]}</span>
                <span className="mono text-[10px] text-faint">{a.ip}</span>
              </li>
            ))}
          </ul>
        </Panel>

        <Panel title="Remediation actions">
          <ul className="space-y-1.5">
            {data.actions.map((a) => (
              <li key={a.id}>
                <label className="row-hover flex cursor-pointer items-start gap-2.5 rounded-md px-2 py-1.5">
                  <input
                    type="checkbox"
                    checked={a.done}
                    disabled={!canWrite || busy}
                    onChange={() => toggleAction(a.id, a.done)}
                    className="mt-0.5 size-3.5 accent-[#22d3ee]"
                    aria-label={a.description}
                  />
                  <span className="min-w-0 flex-1">
                    <span className={`block text-[12px] ${a.done ? "text-faint line-through" : "text-snow"}`}>{a.description}</span>
                    <span className="text-[10px] text-faint">
                      {a.created_by} · {timeAgo(a.created_at)}
                    </span>
                  </span>
                </label>
              </li>
            ))}
          </ul>
          {canWrite && (
            <form onSubmit={addAction} className="mt-3 flex gap-2 border-t border-edge pt-3">
              <TextInput value={action} onChange={setAction} placeholder="Add remediation action..." ariaLabel="New remediation action" />
              <Button type="submit" variant="primary" disabled={busy || action.trim().length < 3}>
                Add
              </Button>
            </form>
          )}
        </Panel>

        <Panel title="Analyst notes">
          {canWrite ? (
            <form onSubmit={addNote} className="space-y-2">
              <textarea
                value={note}
                onChange={(e) => setNote(e.target.value)}
                rows={3}
                maxLength={2000}
                placeholder={`Add a note as ${user?.username}...`}
                className="w-full resize-y rounded-lg border border-edge bg-carbon px-3 py-2 text-[12px] text-snow placeholder:text-faint focus:border-glow-cyan/50 focus:outline-none"
              />
              <div className="flex items-center justify-between">
                <span className="mono text-[10px] text-faint">{note.length}/2000</span>
                <Button type="submit" variant="primary" disabled={busy || note.trim().length === 0}>
                  Post note
                </Button>
              </div>
            </form>
          ) : (
            <p className="text-[11.5px] text-faint">Read-only role. Notes and actions require an analyst account.</p>
          )}
        </Panel>
      </div>
    </PageContainer>
  );
}

const TIMELINE_COLOR: Record<string, string> = {
  status: "#5b9dff",
  note: "#8b98ab",
  action: "#34d399",
  evidence: "#a78bfa",
  system: "#5c6a7e",
};