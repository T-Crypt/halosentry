import { Router } from "express";
import { getDb, jsonArr, qAll, qGet } from "../db.js";
import { audit } from "../audit.js";
import { ah, AppError } from "../errors.js";
import { requireRole } from "../auth.js";
import { qEnum, qInt, qStr, vEnum, vId, vStr } from "../validate.js";
import type { IncidentDetail, IncidentStatus, IncidentSummary, MitreTechnique, Asset, Evidence, IncidentAction, TimelineEntry } from "@shared/types";

export const incidentsRouter = Router();

const STATUSES: readonly IncidentStatus[] = ["new", "triaged", "investigating", "contained", "resolved"] as const;
const SEVERITIES = ["critical", "high", "medium", "low"] as const;

function summaryRow(r: Record<string, unknown>): IncidentSummary {
  return {
    id: Number(r.id),
    title: r.title as string,
    severity: r.severity as IncidentSummary["severity"],
    status: r.status as IncidentStatus,
    assignee: (r.assignee as string) ?? null,
    opened_at: r.opened_at as string,
    updated_at: r.updated_at as string,
    threat_name: (r.threat_name as string) ?? null,
    asset_count: Number(r.asset_count),
  };
}

const summarySelect = `
  SELECT i.id, i.title, i.severity, i.status, i.assignee, i.opened_at, i.updated_at,
         t.name AS threat_name,
         (SELECT COUNT(*) FROM incident_assets ia WHERE ia.incident_id = i.id) AS asset_count
  FROM incidents i LEFT JOIN threats t ON t.id = i.threat_id`;

incidentsRouter.get(
  "/",
  ah(async (req, res) => {
    const db = getDb();
    const sp = new URLSearchParams(req.url.split("?")[1] ?? "");
    const q = qStr(sp, "q", 120)?.toLowerCase();
    const status = qEnum(sp, "status", STATUSES);
    const severity = qEnum(sp, "severity", SEVERITIES);
    const limit = qInt(sp, "limit", { min: 1, max: 100, fallback: 50, label: "limit" })!;
    const offset = qInt(sp, "offset", { min: 0, fallback: 0, label: "offset" })!;

    const where: string[] = [];
    const params: (string | number)[] = [];
    if (q) {
      where.push("(LOWER(i.title) LIKE ? OR LOWER(i.description) LIKE ?)");
      const like = `%${q}%`;
      params.push(like, like);
    }
    if (status) {
      where.push("i.status = ?");
      params.push(status);
    }
    if (severity) {
      where.push("i.severity = ?");
      params.push(severity);
    }
    const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";

    const total = qGet<{ n: number }>(db, `SELECT COUNT(*) AS n FROM incidents i ${whereSql}`, ...params)!.n;
    const rows = qAll<Record<string, unknown>>(
      db,
      `${summarySelect} ${whereSql} ORDER BY i.updated_at DESC LIMIT ? OFFSET ?`,
      ...params,
      limit,
      offset,
    );

    res.json({ items: rows.map(summaryRow), total, limit, offset });
  }),
);

incidentsRouter.get(
  "/:id(\\d+)",
  ah(async (req, res) => {
    const db = getDb();
    const id = vId(req.params.id);
    const row = qGet<Record<string, unknown>>(db, `${summarySelect} WHERE i.id = ?`, id);
    if (!row) throw new AppError(404, "Incident not found", "not_found");

    const full = qGet<{ description: string; mitre_techniques: string }>(
      db,
      "SELECT description, mitre_techniques FROM incidents WHERE id = ?",
      id,
    )!;

    const assets = qAll<Asset>(
      db,
      `SELECT a.* FROM assets a JOIN incident_assets ia ON ia.asset_id = a.id
       WHERE ia.incident_id = ? ORDER BY a.criticality DESC, a.hostname`,
      id,
    );

    const timeline = qAll<TimelineEntry>(
      db,
      "SELECT id, kind, actor, summary, detail, created_at FROM incident_timeline WHERE incident_id = ? ORDER BY created_at DESC, id DESC",
      id,
    );

    const evidence = qAll<Evidence>(
      db,
      "SELECT id, kind, label, artifact, size_bytes, collected_at FROM incident_evidence WHERE incident_id = ? ORDER BY collected_at",
      id,
    );

    const actions = qAll<IncidentAction>(
      db,
      "SELECT id, description, done, created_by, created_at FROM incident_actions WHERE incident_id = ? ORDER BY created_at",
      id,
    ).map((a) => ({ ...a, done: Boolean(a.done) }));

    const detail: IncidentDetail = {
      ...summaryRow(row),
      description: full.description,
      mitre_techniques: jsonArr<MitreTechnique>(full.mitre_techniques),
      assets,
      timeline,
      evidence,
      actions,
    };
    res.json(detail);
  }),
);

// --- analyst writes ---

incidentsRouter.patch(
  "/:id(\\d+)",
  requireRole("admin", "analyst"),
  ah(async (req, res) => {
    const db = getDb();
    const id = vId(req.params.id);
    const body = (req.body ?? {}) as Record<string, unknown>;
    const status = vEnum(body.status, STATUSES, "status");

    const existing = qGet<{ status: string }>(db, "SELECT status FROM incidents WHERE id = ?", id);
    if (!existing) throw new AppError(404, "Incident not found", "not_found");
    if (existing.status === status) {
      res.json(summaryRow(qGet<Record<string, unknown>>(db, `${summarySelect} WHERE i.id = ?`, id)!));
      return;
    }

    const now = new Date().toISOString();
    db.prepare("UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?").run(status, now, id);
    db.prepare(
      "INSERT INTO incident_timeline (incident_id, kind, actor, summary, detail, created_at) VALUES (?, 'status', ?, ?, ?, ?)",
    ).run(id, req.user?.username ?? "unknown", `Status changed: ${existing.status} -> ${status}`, null, now);
    audit(db, {
      actor: req.user?.username ?? "unknown",
      action: "incident_status",
      entityType: "incident",
      entityId: id,
      before: existing.status,
      after: status,
    });

    res.json(summaryRow(qGet<Record<string, unknown>>(db, `${summarySelect} WHERE i.id = ?`, id)!));
  }),
);

incidentsRouter.post(
  "/:id(\\d+)/notes",
  requireRole("admin", "analyst"),
  ah(async (req, res) => {
    const db = getDb();
    const id = vId(req.params.id);
    const body = (req.body ?? {}) as Record<string, unknown>;
    const text = vStr(body.body, { min: 1, max: 2000, label: "note" });

    const existing = qGet<{ id: number }>(db, "SELECT id FROM incidents WHERE id = ?", id);
    if (!existing) throw new AppError(404, "Incident not found", "not_found");

    const now = new Date().toISOString();
    const actor = req.user?.username ?? "unknown";
    const info = db
      .prepare("INSERT INTO incident_timeline (incident_id, kind, actor, summary, detail, created_at) VALUES (?, 'note', ?, ?, ?, ?)")
      .run(id, actor, text.length > 80 ? `${text.slice(0, 77)}...` : text, text, now);
    db.prepare("UPDATE incidents SET updated_at = ? WHERE id = ?").run(now, id);

    res.status(201).json({
      id: Number(info.lastInsertRowid),
      kind: "note",
      actor,
      summary: text,
      detail: text,
      created_at: now,
    });
  }),
);

incidentsRouter.post(
  "/:id(\\d+)/actions",
  requireRole("admin", "analyst"),
  ah(async (req, res) => {
    const db = getDb();
    const id = vId(req.params.id);
    const body = (req.body ?? {}) as Record<string, unknown>;
    const description = vStr(body.description, { min: 3, max: 300, label: "description" });

    const existing = qGet<{ id: number }>(db, "SELECT id FROM incidents WHERE id = ?", id);
    if (!existing) throw new AppError(404, "Incident not found", "not_found");

    const now = new Date().toISOString();
    const actor = req.user?.username ?? "unknown";
    const info = db
      .prepare("INSERT INTO incident_actions (incident_id, description, done, created_by, created_at) VALUES (?, ?, 0, ?, ?)")
      .run(id, description, actor, now);
    const action: IncidentAction = {
      id: Number(info.lastInsertRowid),
      description,
      done: false,
      created_by: actor,
      created_at: now,
    };
    db.prepare(
      "INSERT INTO incident_timeline (incident_id, kind, actor, summary, detail, created_at) VALUES (?, 'action', ?, ?, ?, ?)",
    ).run(id, actor, `Remediation action added: ${description}`, null, now);
    db.prepare("UPDATE incidents SET updated_at = ? WHERE id = ?").run(now, id);

    res.status(201).json(action);
  }),
);

// Full delete, used by test cleanup and by analysts closing out scratch
// incidents. Child rows cascade (timeline, evidence, actions, assets).
incidentsRouter.delete(
  "/:id(\\d+)",
  requireRole("admin", "analyst"),
  ah(async (req, res) => {
    const db = getDb();
    const id = vId(req.params.id);
    const existing = qGet<{ id: number; title: string }>(db, "SELECT id, title FROM incidents WHERE id = ?", id);
    if (!existing) throw new AppError(404, "Incident not found", "not_found");
    db.prepare("DELETE FROM incidents WHERE id = ?").run(id);
    audit(db, {
      actor: req.user!.username,
      action: "incident_delete",
      entityType: "incident",
      entityId: id,
      detail: existing.title,
    });
    res.status(204).end();
  }),
);

// Timeline and action deletes exist so a test run can remove the notes and
// remediation steps it wrote to a shared incident.
incidentsRouter.delete(
  "/:id(\\d+)/actions/:actionId(\\d+)",
  requireRole("admin", "analyst"),
  ah(async (req, res) => {
    const db = getDb();
    const id = vId(req.params.id);
    const actionId = vId(req.params.actionId);
    const existing = qGet<{ id: number; description: string }>(
      db,
      "SELECT id, description FROM incident_actions WHERE id = ? AND incident_id = ?",
      actionId,
      id,
    );
    if (!existing) throw new AppError(404, "Action not found", "not_found");
    db.prepare("DELETE FROM incident_actions WHERE id = ?").run(actionId);
    // The add route wrote a timeline entry for this action; remove it with it.
    db.prepare("DELETE FROM incident_timeline WHERE incident_id = ? AND kind = 'action' AND summary = ?").run(
      id,
      `Remediation action added: ${existing.description}`,
    );
    db.prepare("INSERT INTO incident_timeline (incident_id, kind, actor, summary, detail, created_at) VALUES (?, 'system', ?, ?, NULL, ?)").run(
      id,
      req.user!.username,
      "Remediation action removed",
      `action ${actionId}`,
      new Date().toISOString(),
    );
    audit(db, { actor: req.user!.username, action: "incident_action_delete", entityType: "incident", entityId: id, detail: `action ${actionId}` });
    res.status(204).end();
  }),
);

incidentsRouter.delete(
  "/:id(\\d+)/timeline/:entryId(\\d+)",
  requireRole("admin", "analyst"),
  ah(async (req, res) => {
    const db = getDb();
    const id = vId(req.params.id);
    const entryId = vId(req.params.entryId);
    const existing = qGet<{ id: number; kind: string }>(db, "SELECT id, kind FROM incident_timeline WHERE id = ? AND incident_id = ?", entryId, id);
    if (!existing) throw new AppError(404, "Timeline entry not found", "not_found");
    db.prepare("DELETE FROM incident_timeline WHERE id = ?").run(entryId);
    audit(db, { actor: req.user!.username, action: "incident_timeline_delete", entityType: "incident", entityId: id, detail: `entry ${entryId} kind ${existing.kind}` });
    res.status(204).end();
  }),
);

incidentsRouter.patch(
  "/:id(\\d+)/actions/:actionId(\\d+)",
  requireRole("admin", "analyst"),
  ah(async (req, res) => {
    const db = getDb();
    const id = vId(req.params.id);
    const actionId = vId(req.params.actionId);
    const body = (req.body ?? {}) as Record<string, unknown>;
    const done = body.done === true || body.done === "true";

    const existing = qGet<{ id: number }>(db, "SELECT id FROM incident_actions WHERE id = ? AND incident_id = ?", actionId, id);
    if (!existing) throw new AppError(404, "Action not found", "not_found");

    const now = new Date().toISOString();
    db.prepare("UPDATE incident_actions SET done = ? WHERE id = ?").run(done ? 1 : 0, actionId);
    db.prepare(
      "INSERT INTO incident_timeline (incident_id, kind, actor, summary, detail, created_at) VALUES (?, 'action', ?, ?, ?, ?)",
    ).run(id, req.user?.username ?? "unknown", done ? "Remediation action completed" : "Remediation action reopened", null, now);
    db.prepare("UPDATE incidents SET updated_at = ? WHERE id = ?").run(now, id);

    res.json({ id: actionId, done });
  }),
);