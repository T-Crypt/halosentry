import test from "node:test";
import assert from "node:assert/strict";
import { computePosture } from "../server/posture.js";
import {
  HORIZON_MAX_HOURS,
  simulateContagion,
  ttpPressure,
  type ForecastAsset,
  type ForecastInput,
  type ForecastLink,
} from "../server/forecast.js";

function asset(id: number, over: Partial<ForecastAsset> = {}): ForecastAsset {
  return {
    id,
    ip: `10.0.0.${id}`,
    hostname: `host-${id}`,
    kind: "server",
    status: "online",
    risk_score: 30,
    internet_facing: false,
    criticality: 3,
    vulns: { critical: 0, high: 0, medium: 0, low: 0 },
    incidents: [],
    ...over,
  };
}

function link(source: number, target: number, over: Partial<ForecastLink> = {}): ForecastLink {
  return { source, target, kind: "wired", suspicious: false, utilization: 0.5, ...over };
}

const ZERO_INPUT: ForecastInput = { assets: [], links: [], ttps: [], open_incidents: 0 };

/** Three-node chain: seeded server A - B - C. */
function chainInput(): ForecastInput {
  return {
    assets: [
      asset(1, { kind: "server", incidents: [{ severity: "critical", contained: false }] }),
      asset(2, { kind: "workstation" }),
      asset(3, { kind: "database" }),
    ],
    links: [link(1, 2), link(2, 3)],
    ttps: [{ techniques: ["T1021", "T1190"], sophistication: 3 }],
    open_incidents: 1,
  };
}

test("simulation is deterministic: same input, byte-identical result", () => {
  const input = chainInput();
  const a = simulateContagion(input);
  const b = simulateContagion(input);
  const { generated_at: _ga, ...restA } = a;
  const { generated_at: _gb, ...restB } = b;
  assert.deepEqual(restA, restB);
});

test("all probabilities stay in [0,1] and posture in [0,100]", () => {
  const result = simulateContagion(chainInput());
  for (const step of result.steps) {
    assert.ok(step.posture >= 0 && step.posture <= 100, `posture out of range at ${step.hour}`);
    assert.ok(step.expected_compromised >= 0);
    assert.ok(step.likely_compromised >= 0 && step.likely_compromised <= result.asset_count);
    assert.ok(step.critical_infra >= 0);
  }
  for (const node of result.nodes) {
    for (const p of node.series) assert.ok(p >= 0 && p <= 1, `probability out of range on ${node.hostname}`);
    assert.ok(node.pmax <= 1);
  }
});

test("compromise mass never shrinks and posture never climbs (unmitigated)", () => {
  const result = simulateContagion(chainInput());
  for (let i = 1; i < result.steps.length; i++) {
    assert.ok(
      result.steps[i].expected_compromised >= result.steps[i - 1].expected_compromised,
      `expected mass fell between ${result.steps[i - 1].hour}h and ${result.steps[i].hour}h`,
    );
    assert.ok(result.steps[i].posture <= result.steps[i - 1].posture, `posture rose between steps`);
    assert.ok(result.steps[i].projected_incidents >= result.steps[i - 1].projected_incidents);
  }
  for (const node of result.nodes) {
    for (let i = 1; i < node.series.length; i++) {
      assert.ok(node.series[i] >= node.series[i - 1], `likelihood fell on ${node.hostname} at ${i}h`);
    }
  }
});

test("empty graph yields a flat, clean projection", () => {
  const result = simulateContagion(ZERO_INPUT);
  const flat = computePosture({
    criticalOpen: 0,
    highOpen: 0,
    openIncidents: 0,
    offlineAssets: 0,
    degradedAssets: 0,
    meanRisk: 0,
  }).score;
  assert.equal(result.nodes.length, 0);
  assert.equal(result.steps.length, 73);
  for (const step of result.steps) {
    assert.equal(step.expected_compromised, 0);
    assert.equal(step.likely_compromised, 0);
    assert.equal(step.critical_infra, 0);
    assert.equal(step.projected_incidents, 0);
    assert.equal(step.posture, flat);
  }
  assert.equal(result.baseline.posture, Math.round(flat * 10) / 10);
});

test("an isolated seeded node stays put without links", () => {
  const input: ForecastInput = {
    assets: [asset(1, { incidents: [{ severity: "critical", contained: false }] })],
    links: [],
    ttps: [],
    open_incidents: 1,
  };
  const result = simulateContagion(input);
  const series = result.nodes[0].series;
  assert.ok(series[0] >= 0.5, "seeded node starts compromised");
  assert.equal(series[series.length - 1], series[0], "no inflow means no growth");
});

test("compromise travels the chain and decays with distance", () => {
  const result = simulateContagion(chainInput());
  const byHost = new Map(result.nodes.map((n) => [n.hostname, n]));
  const a = byHost.get("host-1")!;
  const b = byHost.get("host-2")!;
  const c = byHost.get("host-3")!;
  assert.ok(a.series[0] >= 0.5, "seeded asset starts compromised");
  assert.ok(c.series[72] > c.series[0], "distant node gains likelihood over the horizon");
  assert.ok(b.series[72] > c.series[72], "nearer node ends higher than farther node");
  assert.ok(a.series[72] >= b.series[72]);
});

test("unpatched vulnerabilities raise the final likelihood", () => {
  const base: ForecastInput = {
    assets: [asset(1, { incidents: [{ severity: "critical", contained: false }] }), asset(2)],
    links: [link(1, 2)],
    ttps: [],
    open_incidents: 1,
  };
  const patched = simulateContagion(base);
  const exposed: ForecastInput = {
    ...base,
    assets: base.assets.map((a) => (a.id === 2 ? { ...a, vulns: { critical: 1, high: 0, medium: 0, low: 0 } } : a)),
  };
  const dirty = simulateContagion(exposed);
  const p = (r: ReturnType<typeof simulateContagion>) => r.nodes.find((n) => n.id === 2)!.pmax;
  assert.ok(p(dirty) > p(patched), "open critical vuln raises peak likelihood");
});

test("suspicious and high-risk links spread faster", () => {
  const base: ForecastInput = {
    assets: [asset(1, { incidents: [{ severity: "critical", contained: false }] }), asset(2), asset(3)],
    links: [link(1, 2), link(2, 3)],
    ttps: [],
    open_incidents: 1,
  };
  const calm = simulateContagion(base);
  const loud: ForecastInput = {
    ...base,
    links: base.links.map((l) => (l.source === 2 ? { ...l, suspicious: true, utilization: 0.95 } : l)),
  };
  const noisy = simulateContagion(loud);
  const at = (r: ReturnType<typeof simulateContagion>, host: string, hour: number) =>
    r.nodes.find((n) => n.hostname === host)!.series[hour];
  assert.ok(at(noisy, "host-3", 24) > at(calm, "host-3", 24), "suspicious link accelerates spread");
});

test("ttp pressure counts techniques and scales with campaigns", () => {
  const none = ttpPressure([]);
  assert.deepEqual({ external: none.external, lateral: none.lateral, impact: none.impact }, { external: 0, lateral: 0, impact: 0 });
  assert.ok(none.pressure > 0 && none.pressure < 1);

  const one = ttpPressure([{ techniques: ["T1021", "T1190", "T1486"], sophistication: 3 }]);
  assert.equal(one.external, 1);
  assert.equal(one.lateral, 1);
  assert.equal(one.impact, 1);

  const many = ttpPressure([
    { techniques: ["T1021"], sophistication: 5 },
    { techniques: ["T1021", "T1190"], sophistication: 4 },
  ]);
  assert.equal(many.lateral, 1, "technique ids deduplicate across campaigns");
  assert.ok(many.pressure > one.pressure, "more campaigns raise pressure");
  assert.ok(many.pressure <= 1);
});

test("lateral TTPs widen the reach of the projection", () => {
  const base: ForecastInput = {
    assets: [asset(1, { incidents: [{ severity: "critical", contained: false }] }), asset(2), asset(3), asset(4)],
    links: [link(1, 2), link(2, 3), link(3, 4)],
    ttps: [],
    open_incidents: 1,
  };
  const calm = simulateContagion(base);
  const lateral: ForecastInput = { ...base, ttps: [{ techniques: ["T1021", "T1021", "T1021"], sophistication: 3 }] };
  const boosted = simulateContagion(lateral);
  const at = (r: ReturnType<typeof simulateContagion>, host: string, hour: number) =>
    r.nodes.find((n) => n.hostname === host)!.series[hour];
  assert.ok(at(boosted, "host-4", 48) > at(calm, "host-4", 48), "lateral movement techniques push farther");
});

test("horizon parameter controls grid length and is clamped", () => {
  assert.equal(simulateContagion({ ...chainInput(), horizonHours: 24 }).steps.length, 25);
  assert.equal(simulateContagion(chainInput()).steps.length, 73);
  assert.equal(simulateContagion({ ...chainInput(), horizonHours: 0 }).steps.length, 2);
  assert.equal(simulateContagion({ ...chainInput(), horizonHours: 9999 }).steps.length, HORIZON_MAX_HOURS + 1);
  for (const result of [simulateContagion(chainInput())]) {
    result.steps.forEach((step, i) => assert.equal(step.hour, i));
  }
});

test("projected posture decays from the live baseline when a blast exists", () => {
  const result = simulateContagion(chainInput());
  assert.ok(result.steps[0].posture < result.baseline.posture, "t=0 projection already counts immediate exposure");
  assert.ok(result.steps[72].posture < result.steps[0].posture, "posture decays over the horizon");
  assert.ok(result.steps[72].projected_incidents > result.steps[0].projected_incidents);
});

test("internet-facing assets are seeded hotter than plain hosts", () => {
  const input: ForecastInput = {
    assets: [
      asset(1, { internet_facing: true, vulns: { critical: 1, high: 1, medium: 0, low: 0 } }),
      asset(2, { internet_facing: false }),
    ],
    links: [],
    ttps: [],
    open_incidents: 0,
  };
  const result = simulateContagion(input);
  const exposed = result.nodes.find((n) => n.id === 1)!;
  const plain = result.nodes.find((n) => n.id === 2)!;
  assert.ok(exposed.p0 > plain.p0);
});