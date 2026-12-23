import { Router } from "express";
import { getDb, jsonArr, qAll, qGet } from "../db.js";
import { ah, AppError } from "../errors.js";
import { qEnum, qInt, qStr, vId } from "../validate.js";
import type { ActorDetail, IncidentSummary, Indicator, MitreTechnique, ThreatActor, ThreatDetail, ThreatSummary } from "@shared/types";

export const threatsRouter = Router();

const SEVERITIES = ["critical", "high", "medium", "low"] as const;
const STATUSES = ["active", "contained", "resolved", "historical"] as const;

interface ThreatRow {
  id: number;
  name: string;
  severity: ThreatSummary["severity"];
  status: ThreatSummary["status"];
  campaign: string;
  first_seen: string;
  last_seen: string;
  description: string;
  activity: string;
  mitre_techniques: string;
  actor_id: number | null;
  actor_name: string | null;
  actor_alias: string | null;
  actor_sophistication: number | null;
  ioc_count: number;
}

interface ActorRow extends Omit<ThreatActor, "active"> {
  active: number;
  threat_count: number;
  active_threat_count: number;
  indicator_count: number;
}

const THREAT_SELECT = `
  SELECT t.id, t.name, t.severity, t.status, t.campaign, t.first_seen, t.last_seen, t.description, t.activity, t.mitre_techniques,
         ta.id AS actor_id, ta.name AS actor_name, ta.alias AS actor_alias, ta.sophistication AS actor_sophistication,
         (SELECT COUNT(*) FROM indicators i WHERE i.threat_id = t.id) AS ioc_count
  FROM threats t LEFT JOIN threat_actors ta ON ta.id = t.actor_id`;

function toSummary(r: ThreatRow): ThreatSummary {
  return {
    id: r.id,
    name: r.name,
    severity: r.severity,
    status: r.status,
    campaign: r.campaign,
    actor: r.actor_id
      ? { id: r.actor_id, name: r.actor_name ?? "", alias: r.actor_alias ?? "", sophistication: r.actor_sophistication ?? 0 }
      : null,
    technique_count: jsonArr<MitreTechnique>(r.mitre_techniques).length,
    first_seen: r.first_seen,
    last_seen: r.last_seen,
    ioc_count: r.ioc_count,
  };
}

threatsRouter.get(
  "/",
  ah(async (req, res) => {
    const db = getDb();
    const sp = new URLSearchParams(req.url.split("?")[1] ?? "");
    const q = qStr(sp, "q", 120)?.toLowerCase();
    const severity = qEnum(sp, "severity", SEVERITIES);
    const status = qEnum(sp, "status", STATUSES);
    const actor = qInt(sp, "actor", { min: 1, label: "actor" });
    const limit = qInt(sp, "limit", { min: 1, max: 100, fallback: 50, label: "limit" })!;
    const offset = qInt(sp, "offset", { min: 0, fallback: 0, label: "offset" })!;

    const where: string[] = [];
    const params: (string | number)[] = [];
    if (q) {
      where.push("(LOWER(t.name) LIKE ? OR LOWER(t.campaign) LIKE ? OR LOWER(t.description) LIKE ? OR LOWER(ta.name) LIKE ?)");
      const like = `%${q}%`;
      params.push(like, like, like, like);
    }
    if (severity) {
      where.push("t.severity = ?");
      params.push(severity);
    }
    if (status) {
      where.push("t.status = ?");
      params.push(status);
    }
    if (actor) {
      where.push("t.actor_id = ?");
      params.push(actor);
    }
    const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";

    const total = qGet<{ n: number }>(db, `SELECT COUNT(*) AS n FROM threats t LEFT JOIN threat_actors ta ON ta.id = t.actor_id ${whereSql}`, ...params)!.n;

    const rows = qAll<ThreatRow>(
      db,
      `${THREAT_SELECT}
       ${whereSql}
       ORDER BY CASE t.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, t.last_seen DESC
       LIMIT ? OFFSET ?`,
      ...params,
      limit,
      offset,
    );

    res.json({ items: rows.map(toSummary), total, limit, offset });
  }),
);

const ACTOR_SELECT = `
  SELECT ta.id, ta.name, ta.alias, ta.origin, ta.sophistication, ta.active, ta.first_seen, ta.description,
         COUNT(t.id) AS threat_count,
         SUM(CASE WHEN t.status IN ('active','contained') THEN 1 ELSE 0 END) AS active_threat_count,
         (SELECT COUNT(*) FROM indicators i JOIN threats t2 ON t2.id = i.threat_id WHERE t2.actor_id = ta.id) AS indicator_count
  FROM threat_actors ta LEFT JOIN threats t ON t.actor_id = ta.id`;

threatsRouter.get(
  "/actors",
  ah(async (_req, res) => {
    const db = getDb();
    const rows = qAll<ActorRow>(db, `${ACTOR_SELECT} GROUP BY ta.id ORDER BY ta.active DESC, ta.sophistication DESC`);
    res.json({ actors: rows.map(toActor) });
  }),
);

threatsRouter.get(
  "/actors/:id",
  ah(async (req, res) => {
    const db = getDb();
    const id = vId(req.params.id);
    const row = qGet<ActorRow>(db, `${ACTOR_SELECT} WHERE ta.id = ? GROUP BY ta.id`, id);
    if (!row) throw new AppError(404, "Actor not found", "not_found");

    const threats = qAll<ThreatRow>(db, `${THREAT_SELECT} WHERE t.actor_id = ? ORDER BY t.last_seen DESC`, id);

    const detail: ActorDetail = { ...toActor(row), threats: threats.map(toSummary) };
    res.json(detail);
  }),
);

function toActor(r: ActorRow): ActorDetail {
  return {
    id: r.id,
    name: r.name,
    alias: r.alias,
    origin: r.origin,
    sophistication: r.sophistication,
    active: Boolean(r.active),
    first_seen: r.first_seen,
    description: r.description,
    threat_count: r.threat_count,
    active_threat_count: r.active_threat_count,
    indicator_count: r.indicator_count,
    threats: [],
  };
}

threatsRouter.get(
  "/:id(\\d+)",
  ah(async (req, res) => {
    const db = getDb();
    const id = vId(req.params.id);
    const row = qGet<ThreatRow>(db, `${THREAT_SELECT} WHERE t.id = ?`, id);
    if (!row) throw new AppError(404, "Threat not found", "not_found");

    const indicators = qAll<Indicator>(
      db,
      "SELECT id, threat_id, type, value, confidence, first_seen FROM indicators WHERE threat_id = ? ORDER BY confidence DESC",
      id,
    );

    const incidents = qAll<IncidentSummary>(
      db,
      `SELECT i.id, i.title, i.severity, i.status, i.assignee, i.opened_at, i.updated_at,
              (SELECT COUNT(*) FROM incident_assets ia WHERE ia.incident_id = i.id) AS asset_count
       FROM incidents i WHERE i.threat_id = ? ORDER BY i.opened_at DESC`,
      id,
    );

    const detail: ThreatDetail = {
      ...toSummary(row),
      description: row.description,
      mitre_techniques: jsonArr<MitreTechnique>(row.mitre_techniques),
      indicators,
      activity: jsonArr<number>(row.activity),
      related_incidents: incidents,
    };
    res.json(detail);
  }),
);