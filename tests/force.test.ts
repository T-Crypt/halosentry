import test from "node:test";
import assert from "node:assert/strict";
import { computeLayout } from "../client/src/lib/force.js";
import type { TopologyLink, TopologyNode } from "../shared/types.js";

function node(id: number, kind: TopologyNode["kind"]): TopologyNode {
  return {
    id,
    hostname: `host-${id}`,
    ip: `10.0.0.${id}`,
    kind,
    os: "test",
    status: "online",
    criticality: 3,
    risk_score: 20,
    agent_version: "1.0.0",
    patch_level: "test",
    internet_facing: false,
    last_seen: new Date().toISOString(),
    threat: { level: "none", label: null },
    open_vulns: 0,
    open_critical_vulns: 0,
  } as TopologyNode;
}

function link(id: number, source: number, target: number, suspicious = false): TopologyLink {
  return {
    id,
    source,
    target,
    kind: "wired",
    bandwidth_mbps: 1000,
    utilization: 0.2,
    suspicious,
  };
}

function fixture(): { nodes: TopologyNode[]; links: TopologyLink[] } {
  const nodes: TopologyNode[] = [];
  const links: TopologyLink[] = [];
  // A spine of three core devices plus rings of endpoints and workstations.
  for (let i = 0; i < 3; i++) nodes.push(node(i, "switch"));
  for (let i = 3; i < 8; i++) {
    nodes.push(node(i, i < 5 ? "server" : "database"));
    links.push(link(links.length, i % 3, i));
  }
  for (let i = 8; i < 28; i++) {
    nodes.push(node(i, i % 2 === 0 ? "workstation" : "endpoint"));
    links.push(link(links.length, 8 + (i % 3), i));
  }
  nodes.push(node(28, "external"));
  links.push(link(links.length, 0, 28, true));
  return { nodes, links };
}

test("layout is deterministic across runs", () => {
  const { nodes, links } = fixture();
  const a = computeLayout(nodes, links);
  const b = computeLayout(nodes, links);
  assert.equal(a.size, nodes.length);
  for (const [id, p] of a) {
    const q = b.get(id);
    assert.ok(q, `missing node ${id}`);
    assert.equal(p.x, q!.x);
    assert.equal(p.y, q!.y);
  }
});

test("positions are finite and inside the layout box", () => {
  const { nodes, links } = fixture();
  const positions = computeLayout(nodes, links);
  for (const p of positions.values()) {
    assert.ok(Number.isFinite(p.x) && Number.isFinite(p.y));
    assert.ok(p.x >= 0 && p.x <= 1200, `x out of bounds: ${p.x}`);
    assert.ok(p.y >= 0 && p.y <= 900, `y out of bounds: ${p.y}`);
  }
});

test("no two nodes collapse onto the same point", () => {
  const { nodes, links } = fixture();
  const positions = computeLayout(nodes, links);
  const seen = new Set<string>();
  for (const p of positions.values()) {
    const key = `${p.x.toFixed(3)},${p.y.toFixed(3)}`;
    assert.ok(!seen.has(key), `duplicate position ${key}`);
    seen.add(key);
  }
});

test("connected nodes end up closer than unconnected ones", () => {
  const { nodes, links } = fixture();
  const positions = computeLayout(nodes, links);
  const dist = (a: number, b: number) => {
    const pa = positions.get(a)!;
    const pb = positions.get(b)!;
    return Math.hypot(pa.x - pb.x, pa.y - pb.y);
  };
  // node 3 is linked to switch 0; node 27 is not linked to switch 0 directly
  // except through the ring, so the linked pair should be closer on average.
  const linked = dist(0, 3);
  const unlinked = (dist(0, 20) + dist(0, 26)) / 2;
  assert.ok(linked < unlinked, `linked ${linked} vs unlinked ${unlinked}`);
});