// Highest-leverage intervention search for the counterfactual sandbox.
//
// Responder capacity is a budget in uniform cost units (every intervention
// costs one). The engine is a sequential greedy: it picks the intervention
// with the largest reduction in expected compromised assets at the horizon,
// applies it to the working scenario, then re-evaluates the remaining
// candidates against the improved state. Re-evaluating matters: two
// interventions can cover the same path, and the second one's leverage drops
// once the first is in place.
//
// Deterministic: same input, same candidate order in, same picks out. Ties
// break on delta posture, then cost, then target id, then kind.

import {
  applyInterventions,
  simulateContagion,
  type ForecastInput,
  type InterventionSpec,
  type InterventionVulnMeta,
} from "./forecast.js";

export type InterventionKind = "quarantine" | "sever" | "patch";

export interface Candidate {
  kind: InterventionKind;
  target_id: number;
  /** Human label for the UI: hostname, link pair or CVE. */
  label: string;
}

export interface RecommendationItem {
  rank: number;
  kind: InterventionKind;
  target_id: number;
  label: string;
  cost: number;
  /** Drop in expected compromised assets at the horizon, versus the state before this pick. */
  delta_expected: number;
  /** Posture improvement at the horizon (positive is better). */
  delta_posture: number;
}

export interface RecommendOptions {
  /** Capacity units available; each intervention costs one. */
  budget: number;
  /** How many interventions to return. */
  k: number;
  /** Horizon in hours used to measure leverage. */
  hours: number;
}

export const RECOMMEND_BUDGET_MAX = 8;
export const RECOMMEND_K_MAX = 6;

interface EndMetrics {
  expected: number;
  posture: number;
}

/** Intervention lists, all present so pushes are never on undefined. */
type SpecLists = { quarantine: number[]; sever: number[]; patch: number[] };

function endMetrics(input: ForecastInput, spec: InterventionSpec, vulnMeta: Map<number, InterventionVulnMeta>, hours: number): EndMetrics {
  const result = simulateContagion({ ...applyInterventions(input, spec, vulnMeta), horizonHours: hours });
  const last = result.steps[result.steps.length - 1];
  return { expected: last.expected_compromised, posture: last.posture };
}

const KIND_ORDER: Record<InterventionKind, number> = { quarantine: 0, sever: 1, patch: 2 };

export function recommendInterventions(
  input: ForecastInput,
  vulnMeta: Map<number, InterventionVulnMeta>,
  candidates: Candidate[],
  opts: RecommendOptions,
): RecommendationItem[] {
  const budget = Math.min(RECOMMEND_BUDGET_MAX, Math.max(1, Math.floor(opts.budget)));
  const k = Math.min(RECOMMEND_K_MAX, Math.max(1, Math.floor(opts.k)));
  const hours = Math.min(168, Math.max(1, Math.floor(opts.hours)));

  const spec: SpecLists = { quarantine: [], sever: [], patch: [] };
  const used = new Set<string>();
  const items: RecommendationItem[] = [];
  let remaining = budget;

  for (let pick = 0; pick < k; pick++) {
    const base = endMetrics(input, spec, vulnMeta, hours);
    let best: { cand: Candidate; deltaExpected: number; deltaPosture: number } | null = null;

    for (const cand of candidates) {
      const key = `${cand.kind}:${cand.target_id}`;
      if (used.has(key)) continue;
      const next: SpecLists = {
        quarantine: [...spec.quarantine],
        sever: [...spec.sever],
        patch: [...spec.patch],
      };
      next[cand.kind].push(cand.target_id);
      const after = endMetrics(input, next, vulnMeta, hours);
      const deltaExpected = round2(base.expected - after.expected);
      const deltaPosture = round1(after.posture - base.posture);
      if (deltaExpected <= 0 && deltaPosture <= 0) continue;
      if (!best || better(cand, deltaExpected, deltaPosture, best.cand, best.deltaExpected, best.deltaPosture)) {
        best = { cand, deltaExpected, deltaPosture };
      }
    }

    if (!best) break;
    used.add(`${best.cand.kind}:${best.cand.target_id}`);
    spec[best.cand.kind].push(best.cand.target_id);
    remaining -= 1;
    items.push({
      rank: items.length + 1,
      kind: best.cand.kind,
      target_id: best.cand.target_id,
      label: best.cand.label,
      cost: 1,
      delta_expected: best.deltaExpected,
      delta_posture: best.deltaPosture,
    });
    if (remaining <= 0) break;
  }

  return items;
}

function better(
  a: Candidate,
  aExpected: number,
  aPosture: number,
  b: Candidate,
  bExpected: number,
  bPosture: number,
): boolean {
  if (aExpected !== bExpected) return aExpected > bExpected;
  if (aPosture !== bPosture) return aPosture > bPosture;
  if (KIND_ORDER[a.kind] !== KIND_ORDER[b.kind]) return KIND_ORDER[a.kind] < KIND_ORDER[b.kind];
  return a.target_id < b.target_id;
}

const round1 = (v: number) => Math.round(v * 10) / 10;
const round2 = (v: number) => Math.round(v * 100) / 100;