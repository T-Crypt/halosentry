import test from "node:test";
import assert from "node:assert/strict";
import {
  applyInterventions,
  simulateContagion,
  type ForecastAsset,
  type ForecastInput,
  type ForecastLink,
} from "../server/forecast.js";
import { recommendInterventions, type Candidate } from "../server/recommend.js";

// --- fixtures ---

function asset(id: number, over: Partial<ForecastAsset> = {}): ForecastAsset {
  return {
    id,
    ip: `10.0.0.${id}`,
    hostname: `host-${id}`,
    kind: "server",
    status: "online",
    risk_score: 20,
    internet_facing: false,
    criticality: 2,
    vulns: { critical: 0, high: 0, medium: 0, low: 0 },
    incidents: [],
    ...over,
  };
}

function link(source: number, target: number, over: Partial<ForecastLink> = {}): ForecastLink {
  return { source, target, kind: "wired", suspicious: false, utilization: 0.4, id: source * 1000 + target, ...over };
}

/** Seed at 1, chain 1->2->3, plus an isolated node 4. */
function chainInput(): ForecastInput {
  return {
    assets: [
      asset(1, { incidents: [{ severity: "critical", contained: false }], vulns: { critical: 1, high: 0, medium: 0, low: 0 } }),
      asset(2),
      asset(3),
      asset(4),
    ],
    links: [link(1, 2), link(2, 3)],
    ttps: [],
    open_incidents: 1,
    horizonHours: 24,
  };
}

const EMPTY_META = new Map<number, { asset_id: number; severity: "critical" | "high" | "medium" | "low" }>();

const stripGenerated = <T extends { generated_at?: string }>(o: T) => {
  const { generated_at: _g, ...rest } = o;
  return rest;
};

// --- applyInterventions ---

test("empty intervention spec reproduces the baseline exactly", () => {
  const input = chainInput();
  const applied = applyInterventions(input, {}, EMPTY_META);
  assert.deepEqual(stripGenerated(simulateContagion(applied)), stripGenerated(simulateContagion(input)));
});

test("applyInterventions does not mutate the input", () => {
  const input = chainInput();
  const snapshot = JSON.stringify(input);
  applyInterventions(input, { quarantine: [2], sever: [1002], patch: [7] }, new Map([[7, { asset_id: 2, severity: "critical" }]]));
  assert.equal(JSON.stringify(input), snapshot);
});

test("quarantine, sever and patch each land where they should", () => {
  const input = chainInput();
  input.assets[1].vulns = { critical: 1, high: 0, medium: 0, low: 0 };
  const meta = new Map([[7, { asset_id: 2, severity: "critical" as const }]]);
  const out = applyInterventions(input, { quarantine: [2], sever: [1002], patch: [7] }, meta);

  assert.equal(out.assets.find((a) => a.id === 2)?.quarantined, true);
  assert.equal(out.assets.find((a) => a.id === 1)?.quarantined, false);
  assert.equal(out.links.some((l) => l.id === 1002), false);
  assert.equal(out.links.length, 1);
  assert.equal(out.assets.find((a) => a.id === 2)?.vulns.critical, 0);
  // The rest of the world is untouched.
  assert.equal(out.assets.find((a) => a.id === 3)?.vulns.critical, 0);
});

// --- simulation invariants under intervention ---

test("quarantining the seed slows spread pointwise", () => {
  const input = chainInput();
  const base = simulateContagion(input);
  const quar = simulateContagion(applyInterventions(input, { quarantine: [1] }, EMPTY_META));
  for (let i = 0; i < base.steps.length; i++) {
    assert.ok(
      quar.steps[i].expected_compromised <= base.steps[i].expected_compromised + 1e-9,
      `hour ${i}: ${quar.steps[i].expected_compromised} > ${base.steps[i].expected_compromised}`,
    );
  }
  assert.ok(quar.steps[quar.steps.length - 1].expected_compromised < base.steps[base.steps.length - 1].expected_compromised);
});

test("severing the bridge isolates the far node", () => {
  const input = chainInput();
  const base = simulateContagion(input);
  // Cut 2->3 (id 2003): node 3 stops receiving, node 2 still falls from node 1.
  const severed = simulateContagion(applyInterventions(input, { sever: [2003] }, EMPTY_META));
  const node = (r: ReturnType<typeof simulateContagion>, id: number) => r.nodes.find((n) => n.id === id)!;
  assert.ok(node(severed, 3).pmax < node(base, 3).pmax);
  assert.ok(node(severed, 2).pmax > node(severed, 3).pmax);
});

test("patching a critical vulnerability lowers that asset's peak", () => {
  const input = chainInput();
  input.assets[1].vulns = { critical: 2, high: 0, medium: 0, low: 0 };
  const meta = new Map([
    [11, { asset_id: 2, severity: "critical" as const }],
    [12, { asset_id: 2, severity: "critical" as const }],
  ]);
  const base = simulateContagion(input);
  const patched = simulateContagion(applyInterventions(input, { patch: [11] }, meta));
  const node = (r: ReturnType<typeof simulateContagion>) => r.nodes.find((n) => n.id === 2)!;
  assert.ok(node(patched).pmax < node(base).pmax);
});

test("T+0 posture reconciles with the live baseline even with seeded mass", () => {
  const result = simulateContagion(chainInput());
  assert.equal(result.steps[0].posture, result.baseline.posture);
});

// --- recommendation engine ---

function candidatesFor(input: ForecastInput): Candidate[] {
  const out: Candidate[] = [];
  for (const a of input.assets) out.push({ kind: "quarantine", target_id: a.id, label: a.hostname });
  for (const l of input.links) out.push({ kind: "sever", target_id: l.id!, label: `${l.source}->${l.target}` });
  return out;
}

test("recommendations are deterministic and respect budget and k", () => {
  const input = chainInput();
  const opts = { budget: 2, k: 3, hours: 24 };
  const first = recommendInterventions(input, EMPTY_META, candidatesFor(input), opts);
  const second = recommendInterventions(input, EMPTY_META, candidatesFor(input), opts);
  assert.deepEqual(first, second);
  assert.ok(first.length <= 2);
  assert.ok(first.length <= 3);
  first.forEach((item, i) => assert.equal(item.rank, i + 1));
  for (const item of first) {
    assert.ok(item.delta_expected > 0 || item.delta_posture > 0);
  }
});

test("applying the recommendations beats the unmitigated baseline", () => {
  const input = chainInput();
  const recs = recommendInterventions(input, EMPTY_META, candidatesFor(input), { budget: 3, k: 3, hours: 24 });
  const spec = { quarantine: [] as number[], sever: [] as number[], patch: [] as number[] };
  for (const r of recs) spec[r.kind].push(r.target_id);
  const applied = simulateContagion(applyInterventions(input, spec, EMPTY_META));
  const base = simulateContagion(input);
  assert.ok(
    applied.steps[applied.steps.length - 1].expected_compromised <
      base.steps[base.steps.length - 1].expected_compromised,
  );
});

test("quarantining everything pins the blast at the seed", () => {
  const input = chainInput();
  const all = input.assets.map((a) => a.id);
  const out = simulateContagion(applyInterventions(input, { quarantine: all }, EMPTY_META));
  const last = out.steps[out.steps.length - 1].expected_compromised;
  // Every link is suppressed, so nothing new crosses; only exposure-seeded mass remains.
  const base = simulateContagion(input);
  assert.ok(last < base.steps[base.steps.length - 1].expected_compromised);
  assert.ok(last >= 0);
});