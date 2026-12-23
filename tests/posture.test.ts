import test from "node:test";
import assert from "node:assert/strict";
import { computePosture } from "../server/posture.js";

const CLEAN = {
  criticalOpen: 0,
  highOpen: 0,
  openIncidents: 0,
  offlineAssets: 0,
  degradedAssets: 0,
  meanRisk: 100,
};

test("clean estate scores 100 with zero deductions", () => {
  const { score, factors } = computePosture(CLEAN);
  assert.equal(score, 100);
  assert.equal(factors.length, 4);
  for (const f of factors) assert.equal(Math.abs(f.points), 0);
});

test("factors sum to the deduction from 100", () => {
  const { score, factors } = computePosture({
    criticalOpen: 2,
    highOpen: 5,
    openIncidents: 3,
    offlineAssets: 2,
    degradedAssets: 1,
    meanRisk: 40,
  });
  const sum = factors.reduce((s, f) => s + f.points, 0);
  assert.ok(Math.abs(100 + sum - score) <= 0.05, `sum ${sum} vs score ${score}`);
});

test("more open critical vulnerabilities lower the score monotonically", () => {
  let prev = Infinity;
  for (let critical = 0; critical <= 10; critical++) {
    const { score } = computePosture({ ...CLEAN, criticalOpen: critical });
    assert.ok(score <= prev, `score went up at critical=${critical}`);
    prev = score;
  }
});

test("each deduction respects its cap", () => {
  const { factors } = computePosture({
    criticalOpen: 100,
    highOpen: 100,
    openIncidents: 100,
    offlineAssets: 100,
    degradedAssets: 100,
    meanRisk: 0,
  });
  const caps = [24, 18, 12, 20];
  factors.forEach((f, i) => {
    assert.ok(Math.abs(f.points) <= caps[i], `${f.label} exceeds cap: ${f.points}`);
  });
});

test("score is clamped and the factor caps set the floor", () => {
  // Caps sum to 74, so the worst possible estate floors at 26, never below 0.
  const worst = computePosture({
    criticalOpen: 999,
    highOpen: 999,
    openIncidents: 999,
    offlineAssets: 999,
    degradedAssets: 999,
    meanRisk: 0,
  });
  assert.equal(worst.score, 26);
  assert.ok(worst.score >= 0 && worst.score <= 100);
  const best = computePosture({ ...CLEAN, meanRisk: 50 });
  assert.ok(best.score >= 0 && best.score <= 100);
});

test("mean risk drives the risk factor", () => {
  const highRisk = computePosture({ ...CLEAN, meanRisk: 0 });
  const lowRisk = computePosture({ ...CLEAN, meanRisk: 90 });
  assert.ok(highRisk.score < lowRisk.score);
  assert.ok(Math.abs(highRisk.factors[3].points - -20) < 1e-9);
});