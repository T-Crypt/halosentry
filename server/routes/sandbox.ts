// Counterfactual sandbox: fork the live environment into what-if scenarios,
// run them against the same contagion model the dashboard projects, and commit
// the winner into an incident response plan. Live rows change only on commit.

import { Router } from "express";
import { getDb, qAll, qGet } from "../db.js";
import { ah, AppError } from "../errors.js";
import { requireRole } from "../auth.js";
import { audit } from "../audit.js";
import { vId, vStr } from "../validate.js";
import {
  applyInterventions,
  simulateContagion,
  type ForecastInput,
  type InterventionSpec,
} from "../forecast.js";
import { loadForecastInput, vulnMetaMap } from "../forecastInput.js";
import {
  RECOMMEND_BUDGET_MAX,
  RECOMMEND_K_MAX,
  recommendInterventions,
  type Candidate,
  type RecommendationItem,
} from "../recommend.js";
import type { SandboxInterventions, SandboxRunResult, SandboxScenario } from "@shared/types";

export const sandboxRouter = Router();

interface ScenarioRow {
  id: number;
  name: string;
  created_by: string;
  created_at: string;
  interventions: string;
  committed_at: string | null;
  committed_incident_id: number | null;
  status: "active" | "committed" | "reverted";
  revert_json: string | null;
}

/** Exact pre-commit row states, stored on the scenario so a commit is undoable. */
interface RevertSnapshot {
  links: { id: number; source: number; target: number; kind: string; bandwidth_mbps: number; utilization: number; suspicious: number }[];
  quarantined: number[];
  vulns: { id: number; status: string }[];
}

function scenarioFromRow(row: ScenarioRow): SandboxScenario {
  return {
    id: row.id,
    name: row.name,
    created_by: row.created_by,
    created_at: row.created_at,
    interventions: parseInterventions(row.interventions),
    committed_at: row.committed_at,
    committed_incident_id: row.committed_incident_id,
    status: row.status ?? "active",
  };
}

function parseInterventions(raw: string): SandboxInterventions {
  try {
    const parsed = JSON.parse(raw) as Partial<SandboxInterventions>;
    return {
      quarantine: Array.isArray(parsed.quarantine) ? parsed.quarantine : [],
      sever: Array.isArray(parsed.sever) ? parsed.sever : [],
      patch: Array.isArray(parsed.patch) ? parsed.patch : [],
    };
  } catch {
    return { quarantine: [], sever: [], patch: [] };
  }
}

/** Validate and normalize a client-supplied intervention set. */
function sanitizeSpec(body: Record<string, unknown>): InterventionSpec {
  const raw = (body.interventions ?? {}) as Record<string, unknown>;
  const ids = (value: unknown, max = 50): number[] => {
    if (!Array.isArray(value)) return [];
    const out: number[] = [];
    for (const v of value) {
      const n = vId(v);
      if (!out.includes(n)) out.push(n);
      if (out.length >= max) break;
    }
    return out;
  };
  return {
    quarantine: ids(raw.quarantine),
    sever: ids(raw.sever),
    patch: ids(raw.patch),
  };
}

function toSpec(spec: InterventionSpec): SandboxInterventions {
  return { quarantine: spec.quarantine ?? [], sever: spec.sever ?? [], patch: spec.patch ?? [] };
}

// --- scenario CRUD ---

sandboxRouter.get(
  "/scenarios",
  requireRole("viewer", "analyst", "admin"),
  ah(async (_req, res) => {
    const rows = qAll<ScenarioRow>(
      getDb(),
      "SELECT * FROM sandbox_scenarios ORDER BY id DESC LIMIT 50",
    );
    res.json({ items: rows.map(scenarioFromRow) });
  }),
);

sandboxRouter.post(
  "/scenarios",
  requireRole("analyst", "admin"),
  ah(async (req, res) => {
    const db = getDb();
    const body = (req.body ?? {}) as Record<string, unknown>;
    const name = vStr(body.name, { min: 3, max: 80, label: "name" });
    const spec = sanitizeSpec(body);
    const now = new Date().toISOString();
    const info = db
      .prepare(
        "INSERT INTO sandbox_scenarios (name, created_by, created_at, interventions) VALUES (?, ?, ?, ?)",
      )
      .run(name, req.user!.username, now, JSON.stringify(toSpec(spec)));
    audit(db, {
      actor: req.user!.username,
      action: "sandbox_create",
      entityType: "scenario",
      entityId: Number(info.lastInsertRowid),
      detail: name,
    });
    const row = qGet<ScenarioRow>(db, "SELECT * FROM sandbox_scenarios WHERE id = ?", info.lastInsertRowid)!;
    res.status(201).json(scenarioFromRow(row));
  }),
);

sandboxRouter.patch(
  "/scenarios/:id(\\d+)",
  requireRole("analyst", "admin"),
  ah(async (req, res) => {
    const db = getDb();
    const id = vId(req.params.id);
    const existing = qGet<ScenarioRow>(db, "SELECT * FROM sandbox_scenarios WHERE id = ?", id);
    if (!existing) throw new AppError(404, "Scenario not found", "not_found");
    if (existing.status !== "active") throw new AppError(409, "Only active scenarios can be edited", "conflict");
    const spec = sanitizeSpec((req.body ?? {}) as Record<string, unknown>);
    db.prepare("UPDATE sandbox_scenarios SET interventions = ? WHERE id = ?").run(
      JSON.stringify(toSpec(spec)),
      id,
    );
    audit(db, {
      actor: req.user!.username,
      action: "sandbox_update",
      entityType: "scenario",
      entityId: id,
    });
    res.json(scenarioFromRow(qGet<ScenarioRow>(db, "SELECT * FROM sandbox_scenarios WHERE id = ?", id)!));
  }),
);

sandboxRouter.delete(
  "/scenarios/:id(\\d+)",
  requireRole("analyst", "admin"),
  ah(async (req, res) => {
    const db = getDb();
    const id = vId(req.params.id);
    const existing = qGet<ScenarioRow>(db, "SELECT * FROM sandbox_scenarios WHERE id = ?", id);
    if (!existing) throw new AppError(404, "Scenario not found", "not_found");
    if (existing.status === "committed") throw new AppError(409, "Committed scenarios are kept for the record", "conflict");
    db.prepare("DELETE FROM sandbox_scenarios WHERE id = ?").run(id);
    audit(db, {
      actor: req.user!.username,
      action: "sandbox_delete",
      entityType: "scenario",
      entityId: id,
      detail: existing.name,
    });
    res.status(204).end();
  }),
);

// --- run: baseline vs scenario, no live writes ---

sandboxRouter.post(
  "/run",
  requireRole("viewer", "analyst", "admin"),
  ah(async (req, res) => {
    const db = getDb();
    const body = (req.body ?? {}) as Record<string, unknown>;
    const rawHours = Number(body.hours ?? 72);
    const horizonHours = Number.isFinite(rawHours)
      ? Math.min(168, Math.max(1, Math.floor(rawHours)))
      : 72;

    let spec = sanitizeSpec(body);
    if (body.scenario_id !== undefined) {
      const row = qGet<ScenarioRow>(db, "SELECT * FROM sandbox_scenarios WHERE id = ?", vId(body.scenario_id));
      if (!row) throw new AppError(404, "Scenario not found", "not_found");
      spec = parseInterventions(row.interventions);
    }

    const { input, vulnMeta } = loadForecastInput(db);
    const metaMap = vulnMetaMap(vulnMeta);
    const baseInput: ForecastInput = { ...input, horizonHours };
    const base = simulateContagion(baseInput);
    const scenario = simulateContagion({
      ...applyInterventions(input, spec, metaMap),
      horizonHours,
    });

    const baseSteps = base.steps;
    const scenSteps = scenario.steps;
    const lastBase = baseSteps[baseSteps.length - 1];
    const lastScen = scenSteps[scenSteps.length - 1];
    let maxGap = 0;
    for (let i = 0; i < baseSteps.length; i++) {
      const gap = baseSteps[i].expected_compromised - scenSteps[i].expected_compromised;
      if (gap > maxGap) maxGap = gap;
    }

    const result: SandboxRunResult = {
      horizon_hours: horizonHours,
      baseline: base.baseline,
      baseline_steps: baseSteps,
      scenario_steps: scenSteps,
      delta: {
        expected_at_end: round2(lastScen.expected_compromised - lastBase.expected_compromised),
        posture_at_end: round1(lastScen.posture - lastBase.posture),
        likely_at_end: lastScen.likely_compromised - lastBase.likely_compromised,
        max_blast_gap: round2(maxGap),
      },
    };
    res.json(result);
  }),
);

// --- recommendations under a capacity budget ---

sandboxRouter.get(
  "/recommendations",
  requireRole("viewer", "analyst", "admin"),
  ah(async (req, res) => {
    const db = getDb();
    const budgetRaw = Number(req.query.budget ?? 3);
    const kRaw = Number(req.query.k ?? 3);
    const budget = Number.isFinite(budgetRaw) ? Math.min(RECOMMEND_BUDGET_MAX, Math.max(1, Math.floor(budgetRaw))) : 3;
    const k = Number.isFinite(kRaw) ? Math.min(RECOMMEND_K_MAX, Math.max(1, Math.floor(kRaw))) : 3;

    const { input, linkMeta, vulnMeta } = loadForecastInput(db);
    const host = new Map(input.assets.map((a) => [a.id, a.hostname]));

    const candidates: Candidate[] = [];
    for (const a of input.assets) {
      if (a.quarantined) continue;
      candidates.push({ kind: "quarantine", target_id: a.id, label: `Quarantine ${a.hostname} (${a.ip})` });
    }
    for (const l of linkMeta) {
      candidates.push({
        kind: "sever",
        target_id: l.id,
        label: `Sever link ${host.get(l.source) ?? l.source} -> ${host.get(l.target) ?? l.target}`,
      });
    }
    for (const v of vulnMeta) {
      if (!v.patch_available) continue;
      candidates.push({
        kind: "patch",
        target_id: v.id,
        label: `Patch CVE on ${host.get(v.asset_id) ?? v.asset_id}`,
      });
    }

    const items: RecommendationItem[] = recommendInterventions(input, vulnMetaMap(vulnMeta), candidates, {
      budget,
      k,
      hours: 72,
    });
    res.json({ budget, k, hours: 72, items });
  }),
);

// --- commit: the only path that touches live rows ---

sandboxRouter.post(
  "/scenarios/:id(\\d+)/commit",
  requireRole("analyst", "admin"),
  ah(async (req, res) => {
    const db = getDb();
    const id = vId(req.params.id);
    const row = qGet<ScenarioRow>(db, "SELECT * FROM sandbox_scenarios WHERE id = ?", id);
    if (!row) throw new AppError(404, "Scenario not found", "not_found");
    if (row.status !== "active") throw new AppError(409, "Scenario already committed", "conflict");

    const spec = parseInterventions(row.interventions);
    const { input, vulnMeta } = loadForecastInput(db);
    const metaMap = vulnMetaMap(vulnMeta);

    // Stale ids: the world moved since the scenario was built.
    const assetIds = new Set(input.assets.map((a) => a.id));
    const linkIds = new Set(input.links.map((l) => l!.id!));
    const openPatchable = new Set(vulnMeta.filter((v) => v.patch_available).map((v) => v.id));
    for (const a of spec.quarantine ?? []) {
      if (!assetIds.has(a)) throw new AppError(409, `Asset ${a} no longer exists; scenario is stale`, "conflict");
    }
    for (const l of spec.sever ?? []) {
      if (!linkIds.has(l)) throw new AppError(409, `Link ${l} no longer exists; scenario is stale`, "conflict");
    }
    for (const v of spec.patch ?? []) {
      if (!openPatchable.has(v)) throw new AppError(409, `Vulnerability ${v} is gone or already patched; scenario is stale`, "conflict");
    }

    // Projected effect, recorded in the plan.
    const before = simulateContagion({ ...input, horizonHours: 72 });
    const after = simulateContagion({
      ...applyInterventions(input, spec, metaMap),
      horizonHours: 72,
    });
    const bLast = before.steps[before.steps.length - 1];
    const aLast = after.steps[after.steps.length - 1];

    const now = new Date().toISOString();
    const actor = req.user!.username;

    // Snapshot the exact rows this commit will change, so POST /:id/revert
    // can put the world back without guessing.
    const snapshot: RevertSnapshot = { links: [], quarantined: [], vulns: [] };
    for (const l of spec.sever ?? []) {
      const link = qGet<RevertSnapshot["links"][number]>(
        db,
        "SELECT id, source, target, kind, bandwidth_mbps, utilization, suspicious FROM network_links WHERE id = ?",
        l,
      );
      if (link) snapshot.links.push(link);
    }
    for (const a of spec.quarantine ?? []) {
      const cur = qGet<{ quarantined: number }>(db, "SELECT quarantined FROM assets WHERE id = ?", a);
      if (cur && cur.quarantined === 0) snapshot.quarantined.push(a);
    }
    for (const v of spec.patch ?? []) {
      const cur = qGet<{ status: string }>(db, "SELECT status FROM vulnerabilities WHERE id = ?", v);
      if (cur) snapshot.vulns.push({ id: v, status: cur.status });
    }
    let incidentId = 0;
    const lines = [
      `Quarantined hosts: ${(spec.quarantine ?? []).join(", ") || "none"}`,
      `Severed links: ${(spec.sever ?? []).join(", ") || "none"}`,
      `Patched vulnerabilities: ${(spec.patch ?? []).join(", ") || "none"}`,
      `Projected at T+72h: expected compromised ${bLast.expected_compromised} -> ${aLast.expected_compromised}, posture ${bLast.posture} -> ${aLast.posture}`,
    ];

    db.exec("BEGIN");
    try {
      if ((spec.quarantine ?? []).length) {
        const stmt = db.prepare("UPDATE assets SET quarantined = 1 WHERE id = ?");
        for (const a of spec.quarantine ?? []) stmt.run(a);
      }
      if ((spec.sever ?? []).length) {
        const stmt = db.prepare("DELETE FROM network_links WHERE id = ?");
        for (const l of spec.sever ?? []) stmt.run(l);
      }
      if ((spec.patch ?? []).length) {
        const stmt = db.prepare("UPDATE vulnerabilities SET status = 'patched' WHERE id = ?");
        for (const v of spec.patch ?? []) stmt.run(v);
      }

      const incident = db
        .prepare(
          `INSERT INTO incidents (title, severity, status, assignee, threat_id, mitre_techniques, opened_at, updated_at, description)
           VALUES (?, 'high', 'new', NULL, NULL, '[]', ?, ?, ?)`,
        )
        .run(`IR plan: ${row.name}`, now, now, lines.join("\n"));
      incidentId = Number(incident.lastInsertRowid);

      // The plan's incident carries the hosts it acts on, so the IR view
      // shows what the interventions touched.
      const affected = new Set<number>(spec.quarantine ?? []);
      for (const l of spec.sever ?? []) {
        const link = input.links.find((x) => x.id === l);
        if (link) {
          affected.add(link.source);
          affected.add(link.target);
        }
      }
      for (const v of spec.patch ?? []) {
        const meta = metaMap.get(v);
        if (meta) affected.add(meta.asset_id);
      }
      const assetStmt = db.prepare("INSERT OR IGNORE INTO incident_assets (incident_id, asset_id) VALUES (?, ?)");
      for (const a of affected) assetStmt.run(incidentId, a);

      db.prepare(
        "INSERT INTO incident_timeline (incident_id, kind, actor, summary, detail, created_at) VALUES (?, 'system', ?, ?, ?, ?)",
      ).run(
        incidentId,
        actor,
        `Committed counterfactual scenario #${row.id} ("${row.name}")`,
        lines.join("\n"),
        now,
      );

      const host = new Map(input.assets.map((a) => [a.id, a.hostname]));
      const actionStmt = db.prepare(
        "INSERT INTO incident_actions (incident_id, description, done, created_by, created_at) VALUES (?, ?, 0, ?, ?)",
      );
      for (const a of spec.quarantine ?? []) {
        actionStmt.run(incidentId, `Quarantine host ${host.get(a) ?? a}`, actor, now);
      }
      for (const l of spec.sever ?? []) {
        const link = input.links.find((x) => x.id === l);
        actionStmt.run(
          incidentId,
          `Sever link ${link ? `${host.get(link.source)} -> ${host.get(link.target)}` : `#${l}`}`,
          actor,
          now,
        );
      }
      for (const v of spec.patch ?? []) {
        const meta = metaMap.get(v);
        actionStmt.run(incidentId, `Patch vulnerability #${v} on ${host.get(meta?.asset_id ?? 0) ?? "asset"}`, actor, now);
      }

      db.prepare(
        "UPDATE sandbox_scenarios SET committed_at = ?, committed_incident_id = ?, status = 'committed', revert_json = ? WHERE id = ?",
      ).run(now, incidentId, JSON.stringify(snapshot), id);

      audit(db, {
        actor,
        action: "sandbox_commit",
        entityType: "scenario",
        entityId: id,
        detail: `committed as incident ${incidentId}`,
      });
      db.exec("COMMIT");
    } catch (err) {
      db.exec("ROLLBACK");
      throw err;
    }

    res.status(201).json({
      scenario: scenarioFromRow(qGet<ScenarioRow>(db, "SELECT * FROM sandbox_scenarios WHERE id = ?", id)!),
      incident_id: incidentId,
    });
  }),
);

// --- revert: undo a commit from the snapshot it stored ---

sandboxRouter.post(
  "/scenarios/:id(\\d+)/revert",
  requireRole("analyst", "admin"),
  ah(async (req, res) => {
    const db = getDb();
    const id = vId(req.params.id);
    const row = qGet<ScenarioRow>(db, "SELECT * FROM sandbox_scenarios WHERE id = ?", id);
    if (!row) throw new AppError(404, "Scenario not found", "not_found");
    if (row.status !== "committed") throw new AppError(409, "Scenario is not committed", "conflict");
    if (!row.revert_json) throw new AppError(409, "Scenario has no revert snapshot", "conflict");

    const snap = JSON.parse(row.revert_json) as RevertSnapshot;
    const actor = req.user!.username;
    const now = new Date().toISOString();

    db.exec("BEGIN");
    try {
      // Severed links come back with their original ids; a link recreated
      // under a recycled id would be overwritten, which is why the snapshot
      // is taken at commit time and applied while the id is still free.
      const linkStmt = db.prepare(
        "INSERT OR REPLACE INTO network_links (id, source, target, kind, bandwidth_mbps, utilization, suspicious) VALUES (?, ?, ?, ?, ?, ?, ?)",
      );
      for (const l of snap.links) {
        linkStmt.run(l.id, l.source, l.target, l.kind, l.bandwidth_mbps, l.utilization, l.suspicious);
      }
      for (const a of snap.quarantined) {
        db.prepare("UPDATE assets SET quarantined = 0 WHERE id = ?").run(a);
      }
      const vulnStmt = db.prepare("UPDATE vulnerabilities SET status = ? WHERE id = ?");
      for (const v of snap.vulns) vulnStmt.run(v.status, v.id);

      db.prepare("UPDATE sandbox_scenarios SET status = 'reverted' WHERE id = ?").run(id);
      if (row.committed_incident_id) {
        db.prepare(
          "INSERT INTO incident_timeline (incident_id, kind, actor, summary, detail, created_at) VALUES (?, 'system', ?, ?, ?, ?)",
        ).run(
          row.committed_incident_id,
          actor,
          `Reverted the committed interventions of scenario #${row.id} ("${row.name}")`,
          "Live rows restored from the commit snapshot.",
          now,
        );
      }
      audit(db, {
        actor,
        action: "sandbox_revert",
        entityType: "scenario",
        entityId: id,
        detail: `restored ${snap.links.length} links, ${snap.quarantined.length} assets, ${snap.vulns.length} vulnerabilities`,
      });
      db.exec("COMMIT");
    } catch (err) {
      db.exec("ROLLBACK");
      throw err;
    }

    res.json(scenarioFromRow(qGet<ScenarioRow>(db, "SELECT * FROM sandbox_scenarios WHERE id = ?", id)!));
  }),
);

const round1 = (v: number) => Math.round(v * 10) / 10;
const round2 = (v: number) => Math.round(v * 100) / 100;