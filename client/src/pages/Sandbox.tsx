import { useMemo, useState } from "react";
import type {
  RecommendationResult,
  SandboxInterventions,
  SandboxRunResult,
  SandboxScenario,
  TopologyPayload,
  Vulnerability,
} from "@shared/types";
import { useApi } from "../lib/useApi";
import { api } from "../api";
import { useAuth } from "../auth";
import { PageContainer } from "../components/Layout";
import { Button, EmptyState, ErrorState, Panel, Select, Spinner, TextInput, toast } from "../components/ui";
import { CompareChart } from "../components/CompareChart";

const EMPTY: SandboxInterventions = { quarantine: [], sever: [], patch: [] };

const n1 = (v: number) => v.toFixed(1);
const n2 = (v: number) => v.toFixed(2);
const n0 = (v: number) => Math.round(v).toString();

type Kind = keyof SandboxInterventions;

export function Sandbox() {
  const { canWrite } = useAuth();
  const topo = useApi<TopologyPayload>("/network/topology");
  const vulns = useApi<{ items: Vulnerability[] }>("/vulns?status=open&limit=200");
  const scenarios = useApi<{ items: SandboxScenario[] }>("/sandbox/scenarios");

  const [draft, setDraft] = useState<SandboxInterventions>(EMPTY);
  const [activeId, setActiveId] = useState<number | null>(null);
  const [newName, setNewName] = useState("");
  const [selAsset, setSelAsset] = useState("");
  const [selLink, setSelLink] = useState("");
  const [selVuln, setSelVuln] = useState("");
  const [run, setRun] = useState<SandboxRunResult | null>(null);
  const [running, setRunning] = useState(false);
  const [runErr, setRunErr] = useState<string | null>(null);
  const [recs, setRecs] = useState<RecommendationResult | null>(null);
  const [budget, setBudget] = useState("3");
  const [k, setK] = useState("3");
  const [busy, setBusy] = useState(false);

  const host = useMemo(() => {
    const m = new Map<number, string>();
    for (const n of topo.data?.nodes ?? []) m.set(n.id, n.hostname);
    return m;
  }, [topo.data]);

  const active: SandboxScenario | null =
    (scenarios.data?.items ?? []).find((s) => s.id === activeId) ?? null;

  // The row of the scenario being edited shows the draft in hand: unsaved
  // additions are the working set the analyst is looking at.
  const shownCount = (s: SandboxScenario) => {
    const src = s.id === activeId && active ? draft : s.interventions;
    return src.quarantine.length + src.sever.length + src.patch.length;
  };

  const dirty = useMemo(() => {
    if (!active) return draft.quarantine.length + draft.sever.length + draft.patch.length > 0;
    const a = active.interventions;
    return (
      JSON.stringify([...a.quarantine].sort((x, y) => x - y)) !== JSON.stringify([...draft.quarantine].sort((x, y) => x - y)) ||
      JSON.stringify([...a.sever].sort((x, y) => x - y)) !== JSON.stringify([...draft.sever].sort((x, y) => x - y)) ||
      JSON.stringify([...a.patch].sort((x, y) => x - y)) !== JSON.stringify([...draft.patch].sort((x, y) => x - y))
    );
  }, [active, draft]);

  const add = (kind: Kind, id: number) => {
    setDraft((d) => (d[kind].includes(id) ? d : { ...d, [kind]: [...d[kind], id] }));
    setRun(null);
  };
  const remove = (kind: Kind, id: number) => {
    setDraft((d) => ({ ...d, [kind]: d[kind].filter((v) => v !== id) }));
    setRun(null);
  };

  const createScenario = async () => {
    setBusy(true);
    try {
      const created = await api.post<SandboxScenario>("/sandbox/scenarios", {
        name: newName.trim(),
        interventions: draft,
      });
      setActiveId(created.id);
      setNewName("");
      toast(`Scenario "${created.name}" created`);
      scenarios.reload();
    } catch (e) {
      toast(e instanceof Error ? e.message : "create failed", "err");
    } finally {
      setBusy(false);
    }
  };

  const saveScenario = async () => {
    if (!active) return;
    setBusy(true);
    try {
      await api.patch(`/sandbox/scenarios/${active.id}`, { interventions: draft });
      toast("Scenario saved");
      scenarios.reload();
    } catch (e) {
      toast(e instanceof Error ? e.message : "save failed", "err");
    } finally {
      setBusy(false);
    }
  };

  const deleteScenario = async () => {
    if (!active) return;
    setBusy(true);
    try {
      await api.del(`/sandbox/scenarios/${active.id}`);
      setActiveId(null);
      setDraft(EMPTY);
      toast("Scenario deleted");
      scenarios.reload();
    } catch (e) {
      toast(e instanceof Error ? e.message : "delete failed", "err");
    } finally {
      setBusy(false);
    }
  };

  const runComparison = async (interventions: SandboxInterventions) => {
    setRunning(true);
    setRunErr(null);
    try {
      const result = await api.post<SandboxRunResult>("/sandbox/run", { interventions, hours: 72 });
      setRun(result);
    } catch (e) {
      setRun(null);
      setRunErr(e instanceof Error ? e.message : "run failed");
    } finally {
      setRunning(false);
    }
  };

  const loadRecs = async () => {
    setBusy(true);
    try {
      const result = await api.get<RecommendationResult>(
        `/sandbox/recommendations?budget=${encodeURIComponent(budget)}&k=${encodeURIComponent(k)}`,
      );
      setRecs(result);
    } catch (e) {
      toast(e instanceof Error ? e.message : "recommendations failed", "err");
    } finally {
      setBusy(false);
    }
  };

  const addRecs = () => {
    if (!recs) return;
    setDraft((d) => {
      let next = d;
      for (const item of recs.items) {
        if (next[item.kind].includes(item.target_id)) continue;
        next = { ...next, [item.kind]: [...next[item.kind], item.target_id] };
      }
      return next;
    });
    setRun(null);
    toast(`Added ${recs.items.length} recommended interventions`);
  };

  const commit = async () => {
    if (!active) return;
    setBusy(true);
    try {
      const result = await api.post<{ incident_id: number }>(`/sandbox/scenarios/${active.id}/commit`);
      toast(`Committed: incident #${result.incident_id} created and live state updated`);
      scenarios.reload();
      topo.reload();
      vulns.reload();
    } catch (e) {
      toast(e instanceof Error ? e.message : "commit failed", "err");
    } finally {
      setBusy(false);
    }
  };

  const revert = async () => {
    if (!active) return;
    setBusy(true);
    try {
      await api.post(`/sandbox/scenarios/${active.id}/revert`);
      toast("Commit reverted: live rows restored from the commit snapshot");
      setRun(null);
      scenarios.reload();
      topo.reload();
      vulns.reload();
    } catch (e) {
      toast(e instanceof Error ? e.message : "revert failed", "err");
    } finally {
      setBusy(false);
    }
  };

  const labelFor = (kind: Kind, id: number): string => {
    if (kind === "quarantine") return host.get(id) ?? `asset #${id}`;
    if (kind === "patch") {
      const v = (vulns.data?.items ?? []).find((x) => x.id === id);
      return v ? `${v.cve} on ${v.product}` : `vulnerability #${id}`;
    }
    const link = topo.data?.links.find((l) => l.id === id);
    return link ? `link ${host.get(link.source) ?? link.source} -> ${host.get(link.target) ?? link.target}` : `link #${id}`;
  };

  const chip = (kind: Kind, id: number) => (
    <span
      key={`${kind}:${id}`}
      className="inline-flex items-center gap-1.5 rounded-full border border-edge2 bg-panel2 px-2.5 py-1 text-[11px] text-mist"
    >
      <span className="text-faint uppercase tracking-wide">{kind === "quarantine" ? "quarantine" : kind}</span>
      {labelFor(kind, id)}
      {canWrite && (
        <button
          type="button"
          aria-label={`remove ${labelFor(kind, id)}`}
          className="text-faint hover:text-crit"
          onClick={() => remove(kind, id)}
        >
          ×
        </button>
      )}
    </span>
  );

  const baselineSteps = run?.baseline_steps ?? [];
  const scenarioSteps = run?.scenario_steps ?? [];

  return (
    <PageContainer>
      <div className="grid gap-4 xl:grid-cols-[400px_minmax(0,1fr)]">
      <div className="flex min-w-0 flex-col gap-4">
        <Panel
          title="Scenarios"
          subtitle="Forks of the live graph. Nothing touches live state until you commit."
          actions={
            active && active.status === "active" && canWrite ? (
              <>
                <Button variant="ghost" onClick={saveScenario} disabled={busy || !dirty} title={dirty ? "Save changes" : "No changes"}>
                  Save
                </Button>
                <Button variant="danger" onClick={deleteScenario} disabled={busy}>
                  Delete
                </Button>
              </>
            ) : active && active.status === "committed" && canWrite ? (
              <Button variant="ghost" onClick={revert} disabled={busy} title="Restore live rows from the commit snapshot">
                Revert commit
              </Button>
            ) : null
          }
        >
          {scenarios.error ? (
            <ErrorState message={scenarios.error} onRetry={scenarios.reload} />
          ) : scenarios.loading ? (
            <Spinner />
          ) : (scenarios.data?.items.length ?? 0) === 0 ? (
            <EmptyState title="No scenarios yet" hint="Create one below to fork the live graph." />
          ) : (
            <ul className="flex flex-col gap-1.5">
              {(scenarios.data?.items ?? []).map((s) => (
                <li key={s.id}>
                  <button
                    type="button"
                    onClick={() => {
                      setActiveId(s.id);
                      setDraft(s.interventions);
                      setRun(null);
                    }}
                    className={`flex w-full items-center justify-between gap-2 rounded-lg border px-3 py-2 text-left text-[12px] ${
                      s.id === activeId ? "border-glow-cyan/40 bg-glow-cyan/10 text-snow" : "border-edge text-mist hover:border-edge2"
                    }`}
                  >
                    <span className="truncate">
                      #{s.id} {s.name}
                    </span>
                    {s.status === "committed" ? (
                      <span className="shrink-0 rounded-full border border-ok/40 bg-ok/10 px-2 py-0.5 text-[10px] text-ok">
                        committed → incident #{s.committed_incident_id}
                      </span>
                    ) : s.status === "reverted" ? (
                      <span className="shrink-0 rounded-full border border-glow-amber/40 bg-glow-amber/10 px-2 py-0.5 text-[10px] text-glow-amber">
                        reverted
                      </span>
                    ) : (
                      <span className="shrink-0 text-[10px] text-faint">
                        {shownCount(s)} interventions
                      </span>
                    )}
                  </button>
                </li>
              ))}
            </ul>
          )}
          {canWrite && (
            <div className="mt-3 flex gap-2">
              <TextInput value={newName} onChange={setNewName} placeholder="New scenario name" />
              <Button variant="primary" onClick={createScenario} disabled={busy || newName.trim().length < 3}>
                Create
              </Button>
            </div>
          )}
        </Panel>

        <Panel
          title="Interventions"
          subtitle={active ? `Editing scenario #${active.id}` : "Draft set. Run compares it against the unmitigated baseline."}
        >
          <div className="flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <Select
                value={selAsset}
                onChange={setSelAsset}
                ariaLabel="Quarantine asset"
                options={[
                  { value: "", label: "Quarantine host…" },
                  ...(topo.data?.nodes ?? [])
                    .filter((n) => !n.quarantined && !draft.quarantine.includes(n.id))
                    .map((n) => ({ value: String(n.id), label: `${n.hostname} (${n.ip})` })),
                ]}
              />
              <Button variant="ghost" disabled={!selAsset} onClick={() => { add("quarantine", Number(selAsset)); setSelAsset(""); }}>
                Add
              </Button>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Select
                value={selLink}
                onChange={setSelLink}
                ariaLabel="Sever link"
                options={[
                  { value: "", label: "Sever link…" },
                  ...(topo.data?.links ?? [])
                    .filter((l) => !draft.sever.includes(l.id))
                    .map((l) => ({
                      value: String(l.id),
                      label: `${host.get(l.source) ?? l.source} -> ${host.get(l.target) ?? l.target} (${l.kind})`,
                    })),
                ]}
              />
              <Button variant="ghost" disabled={!selLink} onClick={() => { add("sever", Number(selLink)); setSelLink(""); }}>
                Add
              </Button>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Select
                value={selVuln}
                onChange={setSelVuln}
                ariaLabel="Patch vulnerability"
                options={[
                  { value: "", label: "Patch vulnerability…" },
                  ...(vulns.data?.items ?? [])
                    .filter((v) => v.patch_available && !draft.patch.includes(v.id))
                    .map((v) => ({ value: String(v.id), label: `${v.cve} · ${v.product} (${v.affected_count} hosts)` })),
                ]}
              />
              <Button variant="ghost" disabled={!selVuln} onClick={() => { add("patch", Number(selVuln)); setSelVuln(""); }}>
                Add
              </Button>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {draft.quarantine.map((id) => chip("quarantine", id))}
              {draft.sever.map((id) => chip("sever", id))}
              {draft.patch.map((id) => chip("patch", id))}
              {draft.quarantine.length + draft.sever.length + draft.patch.length === 0 && (
                <p className="text-[11px] text-faint">No interventions yet. The run below is then the plain baseline.</p>
              )}
            </div>
            <div className="flex gap-2">
              <Button variant="primary" onClick={() => runComparison(draft)} disabled={running}>
                {running ? "Simulating…" : "Run 72h comparison"}
              </Button>
              {active && active.status === "active" && canWrite && (
                <Button variant="primary" onClick={commit} disabled={busy} title="Creates an incident and applies these interventions to live state">
                  Commit to IR plan
                </Button>
              )}
            </div>
          </div>
        </Panel>

        <Panel
          title="Recommendations"
          subtitle="Highest-leverage interventions under a responder capacity budget."
        >
          <div className="flex flex-wrap items-center gap-2">
            <label className="flex items-center gap-1.5 whitespace-nowrap text-[11px] text-faint">
              Capacity
              <TextInput value={budget} onChange={setBudget} ariaLabel="budget" type="number" />
            </label>
            <label className="flex items-center gap-1.5 whitespace-nowrap text-[11px] text-faint">
              Top k
              <TextInput value={k} onChange={setK} ariaLabel="k" type="number" />
            </label>
            <Button variant="ghost" onClick={loadRecs} disabled={busy}>
              Compute
            </Button>
            {recs && recs.items.length > 0 && canWrite && (
              <Button variant="primary" onClick={addRecs}>
                Add top {recs.items.length}
              </Button>
            )}
          </div>
          <div className="mt-3 flex flex-col gap-1.5">
            {recs?.items.length === 0 && <p className="text-[11px] text-faint">No intervention beats the baseline under this budget.</p>}
            {(recs?.items ?? []).map((item) => (
              <div key={`${item.rank}:${item.kind}:${item.target_id}`} className="flex items-center justify-between gap-2 rounded-lg border border-edge px-3 py-2">
                <div className="min-w-0">
                  <p className="truncate text-[12px] text-snow">
                    <span className="mr-1.5 rounded bg-panel2 px-1.5 py-0.5 text-[10px] uppercase tracking-wide text-glow-cyan">{item.kind}</span>
                    {item.label}
                  </p>
                  <p className="mt-0.5 text-[10px] text-faint">
                    cost {item.cost} · blast −{n2(item.delta_expected)} at T+72h · posture +{n1(item.delta_posture)} · delay +{n2(item.delay_assets_avg)} assets avg
                  </p>
                </div>
                <span className="shrink-0 text-[11px] text-mist">#{item.rank}</span>
              </div>
            ))}
          </div>
        </Panel>
      </div>

      <div className="flex min-w-0 flex-col gap-4">
        <Panel
          title="Baseline vs scenario"
          subtitle="Unmitigated contagion against the drafted interventions, same model and horizon."
        >
          {runErr && <ErrorState message={runErr} onRetry={() => runComparison(draft)} />}
          {!run && !runErr && !running && (
            <EmptyState title="No run yet" hint="Run a comparison to chart baseline against scenario." />
          )}
          {running && <Spinner />}
          {run && (
            <>
              <div className="mb-4 grid grid-cols-2 gap-2 sm:grid-cols-4">
                <Stat label="Baseline posture (T+0)" value={n1(run.baseline.posture)} tone="text-mist" />
                <Stat label="Scenario posture T+72h" value={n1(run.scenario_steps[run.scenario_steps.length - 1]?.posture ?? 0)} tone="text-glow-cyan" />
                <Stat label="Blast delta T+72h" value={n2(run.delta.expected_at_end)} tone={run.delta.expected_at_end < 0 ? "text-ok" : "text-crit"} />
                <Stat label="Max blast gap" value={n2(run.delta.max_blast_gap)} tone="text-mist" />
              </div>
              <div className="grid gap-6 lg:grid-cols-2">
                <CompareChart
                  base={baselineSteps.map((s) => s.expected_compromised)}
                  scen={scenarioSteps.map((s) => s.expected_compromised)}
                  baseLabel="Baseline expected compromised"
                  scenLabel="Scenario expected compromised"
                />
                <CompareChart
                  base={baselineSteps.map((s) => s.posture)}
                  scen={scenarioSteps.map((s) => s.posture)}
                  baseLabel="Baseline posture"
                  scenLabel="Scenario posture"
                  baseColor="#64748b"
                  scenColor="#22d3ee"
                />
              </div>
              <p className="mt-3 text-[11px] text-faint">
                T+0 reconciles with the live gauge: baseline posture {n1(run.baseline.posture)} equals the first projected
                point {n1(baselineSteps[0]?.posture ?? 0)}. Likely-compromised delta at T+72h: {n0(run.delta.likely_at_end)} assets.
              </p>
            </>
          )}
        </Panel>
        </div>
      </div>
    </PageContainer>
  );
}

function Stat({ label, value, tone }: { label: string; value: string; tone: string }) {
  return (
    <div className="rounded-lg border border-edge bg-panel2 px-3 py-2">
      <p className="text-[10px] uppercase tracking-[0.14em] text-faint">{label}</p>
      <p className={`mono mt-1 text-[18px] font-semibold ${tone}`}>{value}</p>
    </div>
  );
}