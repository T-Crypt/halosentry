import type { PostureFactor } from "@shared/types";

export interface PostureInputs {
  criticalOpen: number;
  highOpen: number;
  openIncidents: number;
  offlineAssets: number;
  degradedAssets: number;
  /** Mean asset risk, 0-100. */
  meanRisk: number;
}

export interface PostureResult {
  score: number;
  factors: PostureFactor[];
}

/**
 * Composite security posture score, 0-100, with the deductions that produced
 * it so the UI can explain itself. Pure function: unit-tested in tests/.
 */
export function computePosture(input: PostureInputs): PostureResult {
  const factors: PostureFactor[] = [
    { label: "Critical + high open vulnerabilities", points: -Math.min(24, input.criticalOpen * 3 + input.highOpen) },
    { label: "Open incidents", points: -Math.min(18, input.openIncidents * 2.5) },
    { label: "Endpoint availability", points: -Math.min(12, input.offlineAssets * 1.5 + input.degradedAssets * 0.75) },
    { label: "Mean asset risk", points: -Math.min(20, (100 - input.meanRisk) * 0.2) },
  ];
  const score = clamp(100 + factors.reduce((sum, f) => sum + f.points, 0), 0, 100);
  return { score: Math.round(score * 10) / 10, factors };
}

function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value));
}