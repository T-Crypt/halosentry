// Single source of truth for turning live database rows into a ForecastInput.
// The forecast route and the sandbox share this loader so a scenario always
// compares against the same graph the dashboard and topology project.

import type { DatabaseSync } from "node:sqlite";
import { qAll, qGet } from "./db.js";
import type { ForecastAsset, ForecastInput, ForecastLink, ForecastTtp } from "./forecast.js";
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
  quarantined: number;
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

export interface LinkRow extends ForecastLink {
  id: number;
}

export interface VulnMetaRow {
  id: number;
  asset_id: number;
  severity: "critical" | "high" | "medium" | "low";
  /** 1 when a vendor patch exists; only these are patch candidates. */
  patch_available: number;
}

export interface ForecastBundle {
  input: ForecastInput;
  /** Link row ids, so a scenario can sever a specific link. */
  linkMeta: LinkRow[];
  /** Open vulnerability rows with the asset and severity each patch removes. */
  vulnMeta: VulnMetaRow[];
}

export function loadForecastInput(db: DatabaseSync, horizonHours?: number): ForecastBundle {
  // Open (open/in_progress) vulnerability counts per asset, joined through the
  // asset_vulnerabilities junction exactly like the vulnerability inventory.
  const assetRows = qAll<AssetRow>(
    db,
    `SELECT a.id, a.ip, a.hostname, a.kind, a.status, a.risk_score, a.internet_facing, a.criticality,
            COALESCE(a.quarantined, 0) AS quarantined,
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

  const postureCounts = qGet<{ critical_open: number; high_open: number }>(
    db,
    `SELECT
       COALESCE(SUM(CASE WHEN severity = 'critical' AND status IN ('open','in_progress') THEN 1 ELSE 0 END), 0) AS critical_open,
       COALESCE(SUM(CASE WHEN severity = 'high'     AND status IN ('open','in_progress') THEN 1 ELSE 0 END), 0) AS high_open
     FROM vulnerabilities`,
  )!;

  const linkRows = qAll<LinkRow>(
    db,
    "SELECT id, source, target, kind, suspicious, utilization FROM network_links",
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
    quarantined: Boolean(r.quarantined),
    vulns: { critical: r.crit, high: r.high, medium: r.med, low: r.low },
    incidents: incidentRows
      .filter((i) => i.asset_id === r.id)
      .map((i) => ({ severity: i.severity, contained: i.status === "contained" })),
  }));

  const ttps: ForecastTtp[] = ttpRows.map((r) => ({
    techniques: (JSON.parse(r.mitre_techniques) as MitreTechnique[]).map((t) => t.id),
    sophistication: r.sophistication,
  }));

  const vulnMeta = qAll<VulnMetaRow>(
    db,
    `SELECT v.id, av.asset_id, v.severity, v.patch_available
     FROM vulnerabilities v
     JOIN asset_vulnerabilities av ON av.vulnerability_id = v.id
     WHERE v.status IN ('open','in_progress')`,
  );

  const input: ForecastInput = {
    assets,
    links: linkRows,
    ttps,
    open_incidents: openIncidents,
    posture_counts: postureCounts,
  };
  if (horizonHours !== undefined) input.horizonHours = horizonHours;
  return { input, linkMeta: linkRows, vulnMeta };
}

/** vulnMeta as a Map for applyInterventions. */
export function vulnMetaMap(rows: VulnMetaRow[]): Map<number, { asset_id: number; severity: "critical" | "high" | "medium" | "low" }> {
  return new Map(rows.map((r) => [r.id, { asset_id: r.asset_id, severity: r.severity }]));
}