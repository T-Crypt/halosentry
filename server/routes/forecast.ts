import { Router } from "express";
import { getDb, qAll, qGet } from "../db.js";
import { ah } from "../errors.js";
import { requireRole } from "../auth.js";
import {
  HORIZON_DEFAULT_HOURS,
  HORIZON_MAX_HOURS,
  simulateContagion,
  type ForecastAsset,
  type ForecastInput,
  type ForecastLink,
  type ForecastTtp,
} from "../forecast.js";
import type { MitreTechnique } from "@shared/types";

interface AssetRow {
  id: number;
  ip: string;
  hostname: string;
  kind: ForecastAsset["kind"];
  status: ForecastAsset["status"];
  risk_score: number;
  internet_facing: number;
  criticality: number;
  crit: number;
  high: number;
  med: number;
  low: number;
}

interface IncidentRow {
  asset_id: number;
  severity: ForecastAsset["incidents"][number]["severity"];
  status: string;
}

interface TtpRow {
  mitre_techniques: string;
  sophistication: number;
}

export const forecastRouter = Router();

forecastRouter.get(
  "/",
  requireRole("viewer", "analyst", "admin"),
  ah(async (req, res) => {
    const db = getDb();

    const rawHours = Number(req.query.hours ?? HORIZON_DEFAULT_HOURS);
    const horizonHours = Number.isFinite(rawHours)
      ? Math.min(HORIZON_MAX_HOURS, Math.max(1, Math.floor(rawHours)))
      : HORIZON_DEFAULT_HOURS;

    // Open (open/in_progress) vulnerability counts per asset, joined through the
    // asset_vulnerabilities junction exactly like the vulnerability inventory.
    const assetRows = qAll<AssetRow>(
      db,
      `SELECT a.id, a.ip, a.hostname, a.kind, a.status, a.risk_score, a.internet_facing, a.criticality,
              COALESCE(SUM(CASE WHEN v.severity = 'critical' AND v.status IN ('open','in_progress') THEN 1 ELSE 0 END), 0) AS crit,
              COALESCE(SUM(CASE WHEN v.severity = 'high'     AND v.status IN ('open','in_progress') THEN 1 ELSE 0 END), 0) AS high,
              COALESCE(SUM(CASE WHEN v.severity = 'medium'   AND v.status IN ('open','in_progress') THEN 1 ELSE 0 END), 0) AS med,
              COALESCE(SUM(CASE WHEN v.severity = 'low'      AND v.status IN ('open','in_progress') THEN 1 ELSE 0 END), 0) AS low
       FROM assets a
       LEFT JOIN asset_vulnerabilities av ON av.asset_id = a.id
       LEFT JOIN vulnerabilities v ON v.id = av.vulnerability_id
       GROUP BY a.id`,
    );

    const incidentRows = qAll<IncidentRow>(
      db,
      `SELECT ia.asset_id, i.severity, i.status
       FROM incidents i
       JOIN incident_assets ia ON ia.incident_id = i.id
       WHERE i.status != 'resolved'`,
    );

    const ttpRows = qAll<TtpRow>(
      db,
      `SELECT t.mitre_techniques, COALESCE(ta.sophistication, 1) AS sophistication
       FROM threats t
       LEFT JOIN threat_actors ta ON ta.id = t.actor_id
       WHERE t.status IN ('active','contained')`,
    );

    const openIncidents =
      qGet<{ n: number }>(db, "SELECT COUNT(*) AS n FROM incidents WHERE status != 'resolved'")!.n;

    const linkRows = qAll<ForecastLink>(
      db,
      "SELECT source, target, kind, suspicious, utilization FROM network_links",
    );

    const assets: ForecastAsset[] = assetRows.map((r) => ({
      id: r.id,
      ip: r.ip,
      hostname: r.hostname,
      kind: r.kind,
      status: r.status,
      risk_score: r.risk_score,
      internet_facing: Boolean(r.internet_facing),
      criticality: r.criticality,
      vulns: { critical: r.crit, high: r.high, medium: r.med, low: r.low },
      incidents: incidentRows
        .filter((i) => i.asset_id === r.id)
        .map((i) => ({ severity: i.severity, contained: i.status === "contained" })),
    }));

    const ttps: ForecastTtp[] = ttpRows.map((r) => ({
      techniques: (JSON.parse(r.mitre_techniques) as MitreTechnique[]).map((t) => t.id),
      sophistication: r.sophistication,
    }));

    const input: ForecastInput = { assets, links: linkRows, ttps, open_incidents: openIncidents, horizonHours };
    res.json(simulateContagion(input));
  }),
);