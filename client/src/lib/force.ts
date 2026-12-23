import type { TopologyLink, TopologyNode } from "@shared/types";

export interface Point {
  x: number;
  y: number;
}

function mulberry32(seed: number) {
  let a = seed;
  return function () {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Deterministic force-directed layout (Fruchterman-Reingold with gravity).
 * Runs synchronously once per topology; stable across reloads because the
 * seed and initial placement are deterministic.
 */
export function computeLayout(nodes: TopologyNode[], links: TopologyLink[], seed = 0x5eed): Map<number, Point> {
  const rnd = mulberry32(seed);
  const n = nodes.length;
  if (n === 0) return new Map();

  const W = 1200;
  const H = 900;
  const area = W * H;
  const k = Math.sqrt(area / n) * 1.0;

  // Initial placement: cluster by kind around a ring so infrastructure sits
  // near the center and edge devices sit outside.
  const kinds = [...new Set(nodes.map((node) => node.kind))];
  const kindAngle = new Map(kinds.map((kind, i) => [kind, (i / kinds.length) * Math.PI * 2]));
  const ringRadius: Record<string, number> = {
    external: 0.46,
    firewall: 0.3,
    router: 0.36,
    switch: 0.22,
    dns: 0.26,
    vpn: 0.3,
    bastion: 0.32,
    server: 0.16,
    database: 0.1,
    cloud: 0.24,
    workstation: 0.34,
    endpoint: 0.4,
    iot: 0.42,
  };

  const pos = new Map<number, Point>();
  const vel = new Map<number, Point>();
  for (const node of nodes) {
    const angle = (kindAngle.get(node.kind) ?? 0) + (rnd() - 0.5) * 0.9;
    const radius = (ringRadius[node.kind] ?? 0.3) * (0.8 + rnd() * 0.4);
    pos.set(node.id, {
      x: W / 2 + Math.cos(angle) * radius * W,
      y: H / 2 + Math.sin(angle) * radius * H,
    });
    vel.set(node.id, { x: 0, y: 0 });
  }

  const byId = new Map(nodes.map((node) => [node.id, node]));
  const edges = links
    .map((l) => ({ s: byId.get(l.source), t: byId.get(l.target), weight: l.suspicious ? 1.6 : 1 }))
    .filter((e): e is { s: TopologyNode; t: TopologyNode; weight: number } => Boolean(e.s && e.t));

  let temp = W / 8;
  const iterations = 420;
  for (let iter = 0; iter < iterations; iter++) {
    // Repulsion between all pairs.
    for (let i = 0; i < n; i++) {
      const a = nodes[i].id;
      const pa = pos.get(a)!;
      for (let j = i + 1; j < n; j++) {
        const b = nodes[j].id;
        const pb = pos.get(b)!;
        let dx = pa.x - pb.x;
        let dy = pa.y - pb.y;
        let dist = Math.hypot(dx, dy);
        if (dist < 0.01) {
          dx = rnd() - 0.5;
          dy = rnd() - 0.5;
          dist = 0.01;
        }
        const force = (k * k) / dist / dist;
        const fx = (dx / dist) * force;
        const fy = (dy / dist) * force;
        vel.get(a)!.x += fx;
        vel.get(a)!.y += fy;
        vel.get(b)!.x -= fx;
        vel.get(b)!.y -= fy;
      }
    }
    // Attraction along links.
    for (const { s, t, weight } of edges) {
      const ps = pos.get(s.id)!;
      const pt = pos.get(t.id)!;
      const dx = ps.x - pt.x;
      const dy = ps.y - pt.y;
      const dist = Math.max(Math.hypot(dx, dy), 0.01);
      const force = ((dist * dist) / k) * 0.035 * weight;
      const fx = (dx / dist) * force;
      const fy = (dy / dist) * force;
      vel.get(s.id)!.x -= fx;
      vel.get(s.id)!.y -= fy;
      vel.get(t.id)!.x += fx;
      vel.get(t.id)!.y += fy;
    }
    // Gravity toward center + apply with cooling.
    for (const node of nodes) {
      const p = pos.get(node.id)!;
      const v = vel.get(node.id)!;
      v.x += (W / 2 - p.x) * 0.005;
      v.y += (H / 2 - p.y) * 0.005;
      const vlen = Math.hypot(v.x, v.y);
      if (vlen > 0) {
        const cap = Math.min(vlen, temp);
        p.x += (v.x / vlen) * cap;
        p.y += (v.y / vlen) * cap;
      }
      p.x = Math.max(40, Math.min(W - 40, p.x));
      p.y = Math.max(40, Math.min(H - 40, p.y));
      v.x = 0;
      v.y = 0;
    }
    temp = Math.max(temp * 0.975, 0.5);
  }

  return pos;
}