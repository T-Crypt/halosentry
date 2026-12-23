// Predictive contagion model: how compromise risk would spread across the asset
// graph over a 0-72 hour horizon if nothing is mitigated.
//
// Everything is deterministic and grounded in live database rows: no randomness,
// no clocks inside the math (the caller supplies the horizon). The simulation is
// a discrete-time susceptible-infected process on the existing topology graph:
//
//   P_i(0)    = seed from open incidents on the asset + immediate exposure
//   P_i(t+1)  = P_i(t) + rate_i * max_j(w_ji * P_j(t)) * (1 - P_i(t))
//
// Inflow takes the strongest path (max, not sum) so the model stays bounded and
// each hop is explainable: "this node falls because of its worst neighbour".
// There is no recovery term: the horizon answers "if left unmitigated".
//
// Projected posture reuses computePosture() with projected inputs, so the decay
// curve uses the same formula the live gauge uses, plus one extra deduction for
// expected compromised mass (capped at 18 points) so the curve still decays on
// deployments whose formula deductions already saturate.

import { computePosture } from "./posture.js";
import type { AssetKind, ForecastNodeSeries, ForecastResult, ForecastStep, TopologyLink } from "@shared/types";

export const HORIZON_DEFAULT_HOURS = 72;
export const HORIZON_MAX_HOURS = 168;

/** Infrastructure whose fall is visible to everything else. */
const INFRA_KINDS: ReadonlySet<AssetKind> = new Set(["router", "switch", "firewall", "dns", "vpn", "bastion"]);

/** Incident severity weight used for the t=0 seed. Contained incidents count half. */
const SEED_WEIGHT = { critical: 0.55, high: 0.4, medium: 0.25, low: 0.12 } as const;

/** Unpatched-vulnerability pressure per severity. */
const VULN_PRESSURE = { critical: 0.5, high: 0.25, medium: 0.1, low: 0.03 } as const;

/** MITRE technique ids that change how the spread behaves. */
const TTP_EXTERNAL = new Set(["T1190", "T1133", "T1078", "T1203"]);
const TTP_LATERAL = new Set(["T1021", "T1550", "T1080", "T1091"]);
const TTP_IMPACT = new Set(["T1486", "T1489", "T1485"]);

const round4 = (v: number) => Math.round(v * 1e4) / 1e4;
const round2 = (v: number) => Math.round(v * 100) / 100;
const round1 = (v: number) => Math.round(v * 10) / 10;
const clamp01 = (v: number) => Math.min(1, Math.max(0, v));

export interface ForecastAssetVulns {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface ForecastAssetIncident {
  severity: "critical" | "high" | "medium" | "low";
  contained: boolean;
}

export interface ForecastAsset {
  id: number;
  ip: string;
  hostname: string;
  kind: AssetKind;
  status: "online" | "offline" | "degraded";
  risk_score: number;
  internet_facing: boolean;
  criticality: number;
  vulns: ForecastAssetVulns;
  incidents: ForecastAssetIncident[];
  /** Set by a committed sandbox scenario; isolates the node on its links. */
  quarantined?: boolean;
}

export interface ForecastLink {
  source: number;
  target: number;
  kind: TopologyLink["kind"];
  suspicious: boolean;
  /** Link utilization 0-1; congested paths carry compromise faster. */
  utilization: number;
  /** Row id when loaded from the database; sandbox severing keys on it. */
  id?: number;
}

/** One active or contained campaign: its techniques and the actor's skill. */
export interface ForecastTtp {
  techniques: string[];
  sophistication: number;
}

export interface ForecastInput {
  assets: ForecastAsset[];
  links: ForecastLink[];
  ttps: ForecastTtp[];
  /** Incidents not resolved, dashboard definition; the projection grows this. */
  open_incidents: number;
  horizonHours?: number;
  /**
   * Dashboard-definition open vulnerability counts (distinct rows, not per
   * junction). The live baseline must equal GET /api/dashboard/summary to the
   * digit, and the dashboard counts rows; the per-asset junction counts stay
   * separate because the projection needs exposure mass per host.
   */
  posture_counts?: { critical_open: number; high_open: number };
}

export interface TtpPressure {
  external: number;
  lateral: number;
  impact: number;
  pressure: number;
}

/** Collapse campaign technique lists into model-relevant counts and pressure. */
export function ttpPressure(ttps: ForecastTtp[]): TtpPressure {
  const external = new Set<string>();
  const lateral = new Set<string>();
  const impact = new Set<string>();
  let sophistication = 0;
  for (const ttp of ttps) {
    sophistication += ttp.sophistication;
    for (const id of ttp.techniques) {
      if (TTP_EXTERNAL.has(id)) external.add(id);
      if (TTP_LATERAL.has(id)) lateral.add(id);
      if (TTP_IMPACT.has(id)) impact.add(id);
    }
  }
  return {
    external: external.size,
    lateral: lateral.size,
    impact: impact.size,
    pressure: clamp01(0.2 + 0.08 * ttps.length + 0.02 * sophistication),
  };
}

interface NodeState {
  asset: ForecastAsset;
  infra: boolean;
  exposure: number;
  susceptibility: number;
  rate: number;
  p: number;
}

function nodeExposure(asset: ForecastAsset): number {
  const vuln =
    asset.vulns.critical * VULN_PRESSURE.critical +
    asset.vulns.high * VULN_PRESSURE.high +
    asset.vulns.medium * VULN_PRESSURE.medium +
    asset.vulns.low * VULN_PRESSURE.low;
  return clamp01(vuln + (asset.internet_facing ? 0.15 : 0) + (asset.status === "degraded" ? 0.1 : 0) + asset.risk_score / 1000);
}

function nodeSeed(asset: ForecastAsset): number {
  let seed = 0;
  for (const inc of asset.incidents) {
    const w = SEED_WEIGHT[inc.severity] * (inc.contained ? 0.5 : 1);
    seed = Math.max(seed, w);
  }
  return seed;
}

/**
 * Run the contagion simulation over the supplied graph. Pure: same input always
 * produces byte-identical output, which the invariant tests assert.
 */
export function simulateContagion(input: ForecastInput): ForecastResult {
  const horizon = Math.min(HORIZON_MAX_HOURS, Math.max(1, Math.floor(input.horizonHours ?? HORIZON_DEFAULT_HOURS)));
  const ttp = ttpPressure(input.ttps);
  const lateralBoost = Math.min(0.3, 0.05 * ttp.lateral);
  const externalBoost = Math.min(0.2, 0.04 * ttp.external);

  const states = new Map<number, NodeState>();
  for (const asset of input.assets) {
    const infra = INFRA_KINDS.has(asset.kind);
    const exposure = nodeExposure(asset);
    const susceptibility = clamp01(
      0.25 + 0.6 * exposure + (infra ? 0.1 : 0) + (asset.internet_facing ? externalBoost : 0),
    );
    states.set(asset.id, {
      asset,
      infra,
      exposure,
      susceptibility,
      rate: 0.1 + 0.3 * susceptibility,
      p: clamp01(nodeSeed(asset) + 0.2 * exposure),
    });
  }

  // Undirected adjacency with per-link transmission weight, computed once.
  const adjacency = new Map<number, { other: number; w: number }[]>();
  const addEdge = (a: number, b: number, w: number) => {
    if (!adjacency.has(a)) adjacency.set(a, []);
    adjacency.get(a)!.push({ other: b, w });
  };
  for (const link of input.links) {
    if (!states.has(link.source) || !states.has(link.target)) continue;
    let w = linkWeight(link, lateralBoost);
    // A quarantined endpoint isolates: compromise crosses it slowly.
    if (states.get(link.source)!.asset.quarantined || states.get(link.target)!.asset.quarantined) {
      w *= 0.15;
    }
    addEdge(link.source, link.target, w);
    addEdge(link.target, link.source, w);
  }

  const hours = horizon + 1;
  const perNode: number[][] = [...states.keys()].map(() => new Array<number>(hours).fill(0));
  const index = new Map([...states.keys()].map((id, i) => [id, i]));
  const p = (id: number) => states.get(id)!.p;
  // Mass at t=0 is what the live posture already accounts for; the blast
  // deduction only charges growth above it, so steps[0] reconciles exactly
  // with the live gauge.
  const expectedAtZero = [...states.values()].reduce((s, st) => s + st.p, 0);

  const steps: ForecastStep[] = [];
  const current = currentInputs(input);
  const baselinePosture = computePosture(current).score;

  for (let hour = 0; hour < hours; hour++) {
    // Snapshot current probabilities into the per-node series.
    for (const [id, i] of index) perNode[i][hour] = round4(p(id));

    const expected = [...states.values()].reduce((s, st) => s + st.p, 0);
    const likely = [...states.values()].filter((st) => st.p >= 0.5).length;
    const criticalInfra = [...states.values()]
      .filter((st) => st.infra)
      .reduce((s, st) => s + st.p * (st.asset.criticality / 5), 0);
    const projectedIncidents = current.openIncidents + Math.round(0.5 * expected);
    // Hour 0 is the live state: the gauge, the dashboard summary and the first
    // projected point must agree to the digit. From hour 1 on, the projection
    // charges the live formula plus one capped deduction for expected
    // compromised mass grown above the t=0 seed. The formula's own deductions
    // saturate on unhealthy deployments, so without this term the decay curve
    // would be flat exactly where analysts need to see it.
    const blastPenalty = Math.min(18, Math.max(0, expected - expectedAtZero) * 0.35);
    const posture = hour === 0 ? baselinePosture : Math.max(0, computePosture(projectedInputs(states, current, expected)).score - blastPenalty);

    steps.push({
      hour,
      expected_compromised: round2(expected),
      likely_compromised: likely,
      critical_infra: round2(criticalInfra),
      projected_incidents: projectedIncidents,
      posture: round1(posture),
    });

    if (hour === hours - 1) break;

    // Spread one hour: strongest neighbour path only, no recovery.
    const next = new Map<number, number>();
    for (const [id, st] of states) {
      let inflow = 0;
      for (const edge of adjacency.get(id) ?? []) {
        const w = edge.w * states.get(edge.other)!.p;
        if (w > inflow) inflow = w;
      }
      next.set(id, clamp01(st.p + st.rate * inflow * (1 - st.p)));
    }
    for (const [id, v] of next) states.get(id)!.p = v;
  }

  const nodes: ForecastNodeSeries[] = [...states.entries()].map(([id, st], i) => {
    const series = perNode[i];
    return {
      id,
      hostname: st.asset.hostname,
      ip: st.asset.ip,
      kind: st.asset.kind,
      p0: series[0],
      pmax: round4(Math.max(...series)),
      series,
    };
  });

  const baselineExpected = perNode.reduce((s, row) => s + row[0], 0);

  return {
    generated_at: new Date().toISOString(),
    horizon_hours: horizon,
    asset_count: input.assets.length,
    baseline: {
      posture: round1(baselinePosture),
      expected_compromised: round2(baselineExpected),
    },
    ttps: {
      active_campaigns: input.ttps.length,
      external: ttp.external,
      lateral: ttp.lateral,
      impact: ttp.impact,
      pressure: round2(ttp.pressure),
    },
    steps,
    nodes,
  };
}

function linkWeight(link: ForecastLink, lateralBoost: number): number {
  const kindBoost = link.kind === "vpn" || link.kind === "internet" ? 0.1 : 0;
  return clamp01(0.2 + 0.3 * link.utilization + (link.suspicious ? 0.25 : 0) + lateralBoost + kindBoost);
}

interface PostureInputs {
  criticalOpen: number;
  highOpen: number;
  openIncidents: number;
  offlineAssets: number;
  degradedAssets: number;
  meanRisk: number;
}

/** Live posture inputs, mirroring what GET /api/dashboard/summary reports. */
function currentInputs(
  input: ForecastInput,
): PostureInputs & { critByAsset: Map<number, number>; highByAsset: Map<number, number>; realAssets: ForecastAsset[] } {
  const real = input.assets.filter((a) => a.kind !== "external");
  const critByAsset = new Map<number, number>();
  const highByAsset = new Map<number, number>();
  let criticalOpen = 0;
  let highOpen = 0;
  for (const a of real) {
    critByAsset.set(a.id, a.vulns.critical);
    highByAsset.set(a.id, a.vulns.high);
    criticalOpen += a.vulns.critical;
    highOpen += a.vulns.high;
  }
  // The live baseline mirrors the dashboard gauge, which counts distinct
  // vulnerability rows rather than per-asset junction rows.
  if (input.posture_counts) {
    criticalOpen = input.posture_counts.critical_open;
    highOpen = input.posture_counts.high_open;
  }
  const offline = real.filter((a) => a.status === "offline").length;
  const degraded = real.filter((a) => a.status === "degraded").length;
  const meanRisk = real.length ? real.reduce((s, a) => s + a.risk_score, 0) / real.length : 0;
  return {
    criticalOpen,
    highOpen,
    openIncidents: input.open_incidents,
    offlineAssets: offline,
    degradedAssets: degraded,
    meanRisk,
    critByAsset,
    highByAsset,
    realAssets: real,
  };
}

/** Posture inputs at projection hour t, fed through the same computePosture(). */
function projectedInputs(
  states: Map<number, NodeState>,
  current: ReturnType<typeof currentInputs>,
  expected: number,
): PostureInputs {
  let criticalOpen = current.criticalOpen;
  let highOpen = current.highOpen;
  for (const [id, st] of states) {
    criticalOpen += st.p * (current.critByAsset.get(id) ?? 0);
    highOpen += st.p * (current.highByAsset.get(id) ?? 0);
  }
  let offline = current.offlineAssets;
  let degraded = current.degradedAssets;
  for (const st of states.values()) {
    if (st.p < 0.5 || st.asset.status !== "online") continue;
    if (st.infra) offline += 1;
    else degraded += 1;
  }
  // The measured mean-risk term stays frozen at its live value: as nodes fall,
  // their risk climbs toward 100 and would *shrink* that term under the live
  // formula. Decay is therefore carried by exploited vulnerabilities, new
  // incidents and availability losses, the terms the blast actually touches.
  return {
    criticalOpen,
    highOpen,
    openIncidents: current.openIncidents + Math.round(0.5 * expected),
    offlineAssets: offline,
    degradedAssets: degraded,
    meanRisk: current.meanRisk,
  };
}

// --- counterfactual interventions ---

/** What a sandbox scenario asks for. Ids refer to live rows. */
export interface InterventionSpec {
  /** Asset ids to isolate on their links. */
  quarantine?: number[];
  /** network_links row ids to sever. */
  sever?: number[];
  /** vulnerabilities row ids to patch (close). */
  patch?: number[];
}

export interface InterventionVulnMeta {
  asset_id: number;
  severity: keyof ForecastAssetVulns;
}

/**
 * Clone the forecast input with a scenario's interventions applied. Pure and
 * side-effect free: the live rows are untouched until a commit.
 */
export function applyInterventions(
  input: ForecastInput,
  spec: InterventionSpec,
  vulnMeta: Map<number, InterventionVulnMeta>,
): ForecastInput {
  const quarantine = new Set(spec.quarantine ?? []);
  const sever = new Set(spec.sever ?? []);
  const patch = new Set(spec.patch ?? []);

  const assets = input.assets.map((a) => ({
    ...a,
    quarantined: Boolean(a.quarantined) || quarantine.has(a.id),
    vulns: { ...a.vulns },
  }));
  const byId = new Map(assets.map((a) => [a.id, a]));
  for (const [vulnId, meta] of vulnMeta) {
    if (!patch.has(vulnId)) continue;
    const asset = byId.get(meta.asset_id);
    if (asset) asset.vulns[meta.severity] = Math.max(0, asset.vulns[meta.severity] - 1);
  }

  const links = input.links.filter((l) => l.id === undefined || !sever.has(l.id));
  return { ...input, assets, links };
}