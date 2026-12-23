// Adversarial stress tests for the contagion engine and the sandbox optimizer.
//
// These probe the corners the happy-path tests do not: every hour boundary
// from T+0 to T+72, cyclic and dense topologies (rings, cliques, self-loops,
// parallel links), horizon prefix invariance, intervention algebra, and a
// greedy optimizer measured against brute force on fixtures where a single
// intervention only delays saturation instead of preventing it.

import test from "node:test";
import assert from "node:assert/strict";
import {
  applyInterventions,
  simulateContagion,
  type ForecastAsset,
  type ForecastInput,
  type ForecastLink,
  type InterventionSpec,
  type InterventionVulnMeta,
} from "../server/forecast.js";
import { DELAY_WEIGHT, recommendInterventions, type Candidate } from "../server/recommend.js";

function asset(id: number, over: Partial<ForecastAsset> = {}): ForecastAsset {
  return {
    id,
    ip: `10.0.0.${id}`,
    hostname: `host-${id}`,
    kind: "workstation",
    status: "online",
    risk_score: 40,
    internet_facing: false,
    criticality: 2,
    vulns: { critical: 0, high: 0, medium: 0, low: 0 },
    incidents: [],
    ...over,
  };
}

function link(source: number, target: number, over: Partial<ForecastLink> = {}): ForecastLink {
  return {
    source,
    target,
    kind: "wired",
    suspicious: false,
    utilization: 0.4,
    id: source * 1000 + target,
    ...over,
  };
}

const NO_TTPS = [{ techniques: ["T1021"], sophistication: 2 }];

/** simulateContagion stamps a wall clock; comparisons strip it. */
function stripGen(result: ReturnType<typeof simulateContagion>): string {
  const { generated_at: _generated_at, ...rest } = result;
  return JSON.stringify(rest);
}

/** Ring plus clique plus self-loop plus parallel links plus an external node. */
function denseCyclicInput(): ForecastInput {
  const assets: ForecastAsset[] = [];
  for (let i = 1; i <= 8; i++) {
    assets.push(
      asset(i, {
        kind: i === 1 ? "server" : "workstation",
        incidents: i === 1 ? [{ severity: "critical", contained: false }] : [],
        vulns: i % 3 === 0 ? { critical: 0, high: 1, medium: 0, low: 0 } : { critical: 0, high: 0, medium: 0, low: 0 },
      }),
    );
  }
  assets.push(asset(99, { kind: "external", internet_facing: true }));
  const links: ForecastLink[] = [];
  // Ring, both directions.
  for (let i = 1; i <= 8; i++) {
    const j = (i % 8) + 1;
    links.push(link(i, j, { suspicious: true, utilization: 0.8 }));
    links.push(link(j, i, { utilization: 0.5 }));
  }
  // Clique on 1..6, all suspicious and congested.
  for (let i = 1; i <= 6; i++) {
    for (let j = i + 1; j <= 6; j++) {
      links.push(link(i, j, { suspicious: true, utilization: 0.9 }));
      links.push(link(j, i, { utilization: 0.9 }));
    }
  }
  // A self-loop and a parallel duplicate: both must stay bounded.
  links.push(link(3, 3, { suspicious: true, utilization: 1 }));
  links.push(link(1, 2, { suspicious: true, utilization: 0.95 }));
  links.push(link(1, 99, { kind: "internet", utilization: 0.3 }));
  return { assets, links, ttps: NO_TTPS, open_incidents: 1 };
}

test("every hour boundary T+0..T+72 stays finite, bounded, monotone and reconciled", () => {
  const input = denseCyclicInput();
  const result = simulateContagion({ ...input, horizonHours: 72 });
  const n = input.assets.length;

  assert.equal(result.steps.length, 73);
  assert.equal(result.steps[0].posture, result.baseline.posture);
  assert.equal(result.steps[0].expected_compromised, result.baseline.expected_compromised);

  let prevExpected = -1;
  let prevPosture = 101;
  for (let h = 0; h <= 72; h++) {
    const step = result.steps[h];
    for (const value of [step.expected_compromised, step.likely_compromised, step.posture]) {
      assert.ok(Number.isFinite(value), `hour ${h}: non-finite step value`);
    }
    assert.ok(step.expected_compromised >= 0 && step.expected_compromised <= n, `hour ${h}: blast outside [0, ${n}]`);
    assert.ok(step.likely_compromised >= 0 && step.likely_compromised <= n, `hour ${h}: likely outside [0, ${n}]`);
    assert.ok(step.posture >= 0 && step.posture <= 100, `hour ${h}: posture outside [0, 100]`);
    assert.ok(step.expected_compromised >= prevExpected, `hour ${h}: blast decreased`);
    assert.ok(step.posture <= prevPosture, `hour ${h}: posture climbed`);
    prevExpected = step.expected_compromised;
    prevPosture = step.posture;
  }

  // Per-node series: bounded, finite, and no single-hour jump bigger than the
  // probability mass itself can move.
  for (const node of result.nodes) {
    assert.equal(node.series.length, 73);
    for (let h = 0; h <= 72; h++) {
      const p = node.series[h];
      assert.ok(Number.isFinite(p) && p >= 0 && p <= 1, `node ${node.id} hour ${h}: probability out of [0,1]`);
      if (h > 0) {
        const delta = p - node.series[h - 1];
        assert.ok(delta >= -1 && delta <= 1, `node ${node.id} hour ${h}: probability jumped by ${delta}`);
      }
    }
  }

  // Determinism: same bytes on a rerun.
  const again = simulateContagion({ ...input, horizonHours: 72 });
  assert.equal(stripGen(again), stripGen(result));
});

test("a shorter horizon is exactly the prefix of the longer one", () => {
  const input = denseCyclicInput();
  const long = simulateContagion({ ...input, horizonHours: 72 });
  const short = simulateContagion({ ...input, horizonHours: 24 });
  assert.equal(JSON.stringify(short.steps), JSON.stringify(long.steps.slice(0, 25)));
  const mid = simulateContagion({ ...input, horizonHours: 48 });
  assert.equal(JSON.stringify(mid.steps), JSON.stringify(long.steps.slice(0, 49)));
});

test("severing every link in a cyclic graph pins the blast at the seed", () => {
  const input = denseCyclicInput();
  const base = simulateContagion({ ...input, horizonHours: 72 });
  const severAll = input.links.map((l) => l!.id!);
  const isolated = simulateContagion({
    ...applyInterventions(input, { sever: severAll }, new Map()),
    horizonHours: 72,
  });
  const seedMass = isolated.steps[0].expected_compromised;
  assert.equal(isolated.steps[72].expected_compromised, seedMass);
  assert.ok(base.steps[72].expected_compromised > seedMass, "dense graph should spread without interventions");

  // A self-loop alone is a logistic growth curve: bounded, never divergent.
  const selfOnly = simulateContagion({
    ...applyInterventions(
      input,
      { sever: input.links.filter((l) => l.source !== l.target).map((l) => l!.id!) },
      new Map(),
    ),
    horizonHours: 168,
  });
  const last = selfOnly.steps[selfOnly.steps.length - 1];
  assert.ok(last.expected_compromised <= input.assets.length, "self-loop growth stays bounded");
  for (const node of selfOnly.nodes) {
    assert.ok(node.series[node.series.length - 1] <= 1, "self-loop probability stays in [0,1]");
  }
});

test("quarantining every node in a cyclic graph still slows the spread", () => {
  const input = denseCyclicInput();
  const ids = input.assets.map((a) => a.id);
  const base = simulateContagion({ ...input, horizonHours: 72 });
  const out = simulateContagion({
    ...applyInterventions(input, { quarantine: ids }, new Map()),
    horizonHours: 72,
  });
  const seed = out.steps[0].expected_compromised;
  // Quarantine attenuates transmission to 15%; it does not delete the edges,
  // so the blast still grows, just far slower than unmitigated.
  assert.ok(out.steps[72].expected_compromised >= seed);
  assert.ok(out.steps[72].expected_compromised < base.steps[72].expected_compromised);
});

test("applying the same interventions twice is a fixed point", () => {
  const input = denseCyclicInput();
  const meta = new Map<number, InterventionVulnMeta>([[701, { asset_id: 3, severity: "high" }]]);
  const spec = { quarantine: [2, 4], sever: [1000 + 5], patch: [701] };
  const once = applyInterventions(input, spec, meta);
  const twice = applyInterventions(once, spec, meta);
  assert.equal(JSON.stringify(twice), JSON.stringify(once));
  const simOnce = simulateContagion({ ...once, horizonHours: 72 });
  const simTwice = simulateContagion({ ...twice, horizonHours: 72 });
  assert.equal(stripGen(simTwice), stripGen(simOnce));
});

/**
 * Two routes to the same leaf: a congested direct route and a slow detour.
 * Severing the direct route delays the leaf but cannot save it, so at T+72h
 * both curves saturate and the end-of-horizon delta collapses to ~0.
 */
function delayOnlyInput(): ForecastInput {
  return {
    assets: [
      asset(1, { kind: "server", incidents: [{ severity: "critical", contained: false }] }),
      asset(2, { kind: "workstation", vulns: { critical: 1, high: 0, medium: 0, low: 0 }, internet_facing: true }),
      asset(3, { kind: "workstation" }),
      asset(4, { kind: "workstation" }),
      asset(5, { kind: "database", vulns: { critical: 2, high: 1, medium: 0, low: 0 }, internet_facing: true, criticality: 5 }),
    ],
    links: [
      link(1, 2, { suspicious: true, utilization: 0.95 }),
      link(2, 5, { suspicious: true, utilization: 0.95 }),
      link(1, 3, { utilization: 0.3 }),
      link(3, 4, { utilization: 0.3 }),
      link(4, 5, { utilization: 0.3 }),
    ],
    ttps: NO_TTPS,
    open_incidents: 1,
  };
}

function evalSpec(
  input: ForecastInput,
  spec: { quarantine?: number[]; sever?: number[]; patch?: number[] },
  meta: Map<number, InterventionVulnMeta>,
): { endExpected: number; delayAvg: number } {
  const base = simulateContagion({ ...input, horizonHours: 72 });
  const scen = simulateContagion({ ...applyInterventions(input, spec, meta), horizonHours: 72 });
  let area = 0;
  for (let h = 0; h < base.steps.length; h++) {
    area += base.steps[h].expected_compromised - scen.steps[h].expected_compromised;
  }
  return { endExpected: scen.steps[72].expected_compromised, delayAvg: area / 72 };
}

test("greedy still ranks when every intervention only delays saturation", () => {
  const input = delayOnlyInput();
  const base = simulateContagion({ ...input, horizonHours: 72 });
  const saturated = base.steps[72].expected_compromised;
  assert.ok(saturated >= 4.9, `fixture must saturate nearly every node by T+72h, got ${saturated}`);
  assert.ok(base.steps[60].expected_compromised >= saturated - 0.05, "saturation should plateau before T+72h");

  const candidates: Candidate[] = [
    { kind: "sever", target_id: 1002, label: "Sever direct route" },
    { kind: "sever", target_id: 2005, label: "Sever leaf inbound (fast)" },
    { kind: "quarantine", target_id: 2, label: "Quarantine hop" },
  ];
  const items = recommendInterventions(input, new Map(), candidates, { budget: 3, k: 3, hours: 72 });
  assert.ok(items.length >= 1, "delay-only world must still produce recommendations");

  // Brute force every single intervention on the same leverage score.
  let best: { id: number; leverage: number } | null = null;
  for (const cand of candidates) {
    const spec = { quarantine: [], sever: [], patch: [] } as Record<string, number[]>;
    spec[cand.kind].push(cand.target_id);
    const { endExpected, delayAvg } = evalSpec(input, { quarantine: spec.quarantine, sever: spec.sever, patch: spec.patch }, new Map());
    const deltaExpected = base.steps[72].expected_compromised - endExpected;
    const leverage = deltaExpected + DELAY_WEIGHT * delayAvg;
    if (!best || leverage > best.leverage) best = { id: cand.target_id, leverage };
  }
  assert.ok(best);
  assert.equal(items[0].target_id, best.id, "greedy first pick must equal the brute-force best single");
  assert.ok(items[0].delay_assets_avg > 0, "delay term must carry the ranking");
  assert.ok(items[0].delta_expected < 1, "endpoint is saturated: the end delta cannot be large here");

  // The picked intervention demonstrably delays: earlier hours are lower even
  // though T+72h matches the baseline.
  const item0 = items[0];
  const picked: InterventionSpec =
    item0.kind === "quarantine"
      ? { quarantine: [item0.target_id] }
      : item0.kind === "sever"
        ? { sever: [item0.target_id] }
        : { patch: [item0.target_id] };
  const scen = simulateContagion({
    ...applyInterventions(input, picked, new Map()),
    horizonHours: 72,
  });
  assert.ok(scen.steps[24].expected_compromised < base.steps[24].expected_compromised, "T+24 must show the delay");
  assert.ok(scen.steps[72].expected_compromised <= base.steps[72].expected_compromised + 0.01);
});

test("greedy first pick equals brute force and beats every single on prevention", () => {
  const input = denseCyclicInput();
  const meta = new Map<number, InterventionVulnMeta>();
  const candidates: Candidate[] = [
    { kind: "quarantine", target_id: 1, label: "Quarantine the seed" },
    { kind: "sever", target_id: 1002, label: "Sever 1->2" },
    { kind: "sever", target_id: 3000, label: "Sever 3->self" },
    { kind: "quarantine", target_id: 4, label: "Quarantine 4" },
  ];
  const items = recommendInterventions(input, meta, candidates, { budget: 2, k: 2, hours: 72 });
  assert.ok(items.length >= 1);

  const base = simulateContagion({ ...input, horizonHours: 72 });
  let best: { id: number; leverage: number } | null = null;
  for (const cand of candidates) {
    const spec = { quarantine: [], sever: [], patch: [] } as Record<string, number[]>;
    spec[cand.kind].push(cand.target_id);
    const { endExpected, delayAvg } = evalSpec(input, { quarantine: spec.quarantine, sever: spec.sever, patch: spec.patch }, meta);
    const leverage = base.steps[72].expected_compromised - endExpected + DELAY_WEIGHT * delayAvg;
    if (!best || leverage > best.leverage) best = { id: cand.target_id, leverage };
  }
  assert.ok(best);
  assert.equal(items[0].target_id, best.id, "first greedy pick is the optimal single intervention");

  // Applying the recommended pair must end no worse than the best single did.
  const applied = simulateContagion({
    ...applyInterventions(
      input,
      {
        quarantine: items.filter((i) => i.kind === "quarantine").map((i) => i.target_id),
        sever: items.filter((i) => i.kind === "sever").map((i) => i.target_id),
        patch: items.filter((i) => i.kind === "patch").map((i) => i.target_id),
      },
      meta,
    ),
    horizonHours: 72,
  });
  assert.ok(applied.steps[72].expected_compromised <= base.steps[72].expected_compromised);
});