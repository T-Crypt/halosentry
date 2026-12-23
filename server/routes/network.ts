import { Router } from "express";
import { getDb, jsonArr, qAll, qGet } from "../db.js";
import { ah, AppError } from "../errors.js";
import { requireRole } from "../auth.js";
import { audit } from "../audit.js";
import { vId } from "../validate.js";
import type { Asset, SurfacePayload, SurfaceService, TopologyNode, Vulnerability } from "@shared/types";

export const networkRouter = Router();

interface ThreatIndicatorRow {
  level: "critical" | "elevated" | "watch" | "none";
  label: string | null;
}

interface AssetRow extends Omit<Asset, "quarantined"> {
  open_vulns: number;
  open_critical_vulns: number;
  /** Raw column; mapped to a boolean before it leaves the route. */
  quarantined: number;
}

interface ConnectionRow {
  link_id: number;
  kind: "wired" | "wifi" | "vpn" | "internet";
  utilization: number;
  suspicious: number;
  peer_id: number;
  peer_hostname: string;
  peer_kind: Asset["kind"];
  peer_status: Asset["status"];
}

interface LinkRow {
  id: number;
  source: number;
  target: number;
  kind: "wired" | "wifi" | "vpn" | "internet";
  bandwidth_mbps: number;
  utilization: number;
  suspicious: number;
}

function threatIndicator(db: ReturnType<typeof getDb>, assetId: number): ThreatIndicatorRow {
  const incident = qGet<{ severity: string; title: string }>(
    db,
    `SELECT i.severity, i.title FROM incident_assets ia JOIN incidents i ON i.id = ia.incident_id
     WHERE ia.asset_id = ? AND i.status != 'resolved'
     ORDER BY CASE i.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END LIMIT 1`,
    assetId,
  );
  if (incident) {
    return {
      level: incident.severity === "critical" ? "critical" : incident.severity === "high" ? "elevated" : "watch",
      label: incident.title,
    };
  }
  const suspicious = qGet<{ n: number }>(
    db,
    "SELECT COUNT(*) AS n FROM network_links WHERE suspicious = 1 AND (source = ? OR target = ?)",
    assetId,
    assetId,
  )!;
  if (suspicious.n > 0) return { level: "watch", label: "Suspicious network connection observed" };
  const critVuln = qGet<{ n: number }>(
    db,
    `SELECT COUNT(*) AS n FROM asset_vulnerabilities av JOIN vulnerabilities v ON v.id = av.vulnerability_id
     WHERE av.asset_id = ? AND v.severity = 'critical' AND v.status IN ('open','in_progress')`,
    assetId,
  )!;
  if (critVuln.n > 0) return { level: "watch", label: `${critVuln.n} open critical vulnerabilit${critVuln.n === 1 ? "y" : "ies"}` };
  return { level: "none", label: null };
}

const ASSET_SELECT = `
  SELECT a.*,
         (SELECT COUNT(*) FROM asset_vulnerabilities av JOIN vulnerabilities v ON v.id = av.vulnerability_id
           WHERE av.asset_id = a.id AND v.status IN ('open','in_progress')) AS open_vulns,
         (SELECT COUNT(*) FROM asset_vulnerabilities av JOIN vulnerabilities v ON v.id = av.vulnerability_id
           WHERE av.asset_id = a.id AND v.severity = 'critical' AND v.status IN ('open','in_progress')) AS open_critical_vulns
  FROM assets a`;

networkRouter.get(
  "/topology",
  ah(async (_req, res) => {
    const db = getDb();
    const rows = qAll<AssetRow>(db, `${ASSET_SELECT} ORDER BY a.id`);

    const nodes: TopologyNode[] = rows.map((r) => ({
      ...r,
      internet_facing: Boolean(r.internet_facing),
      quarantined: Boolean(r.quarantined),
      threat: threatIndicator(db, r.id),
    }));

    const links = qAll<LinkRow>(
      db,
      "SELECT id, source, target, kind, bandwidth_mbps, utilization, suspicious FROM network_links ORDER BY id",
    ).map((l) => ({
      id: Number(l.id),
      source: Number(l.source),
      target: Number(l.target),
      kind: l.kind,
      bandwidth_mbps: Number(l.bandwidth_mbps),
      utilization: Number(l.utilization),
      suspicious: Boolean(l.suspicious),
    }));

    res.json({ nodes, links, generated_at: new Date().toISOString() });
  }),
);

networkRouter.get(
  "/nodes/:id",
  ah(async (req, res) => {
    const db = getDb();
    const id = vId(req.params.id);
    const row = qGet<AssetRow>(db, `${ASSET_SELECT} WHERE a.id = ?`, id);
    if (!row) throw new AppError(404, "Node not found", "not_found");

    const node: TopologyNode = {
      ...row,
      internet_facing: Boolean(row.internet_facing),
      quarantined: Boolean(row.quarantined),
      threat: threatIndicator(db, id),
    };

    const connections = qAll<ConnectionRow>(
      db,
      `SELECT l.id AS link_id, l.kind, l.utilization, l.suspicious,
              p.id AS peer_id, p.hostname AS peer_hostname, p.kind AS peer_kind, p.status AS peer_status
       FROM network_links l
       JOIN assets p ON p.id = CASE WHEN l.source = ? THEN l.target ELSE l.source END
       WHERE l.source = ? OR l.target = ?
       ORDER BY l.suspicious DESC, p.hostname`,
      id,
      id,
      id,
    );

    const vulns = qAll<Vulnerability>(
      db,
      `SELECT v.* FROM vulnerabilities v
       JOIN asset_vulnerabilities av ON av.vulnerability_id = v.id
       WHERE av.asset_id = ? ORDER BY v.cvss DESC`,
      id,
    );

    const events = qAll<Record<string, unknown>>(
      db,
      `SELECT e.id, e.ts, e.category, e.severity, e.source_ip, a.hostname AS dest_hostname, e.message, e.count
       FROM security_events e LEFT JOIN assets a ON a.id = e.dest_asset_id
       WHERE e.dest_asset_id = ? ORDER BY e.ts DESC LIMIT 20`,
      id,
    );

    const incidents = qAll<Record<string, unknown>>(
      db,
      `SELECT i.id, i.title, i.severity, i.status, i.assignee, i.opened_at, i.updated_at,
              t.name AS threat_name,
              (SELECT COUNT(*) FROM incident_assets ia WHERE ia.incident_id = i.id) AS asset_count
       FROM incidents i LEFT JOIN threats t ON t.id = i.threat_id
       JOIN incident_assets ia2 ON ia2.incident_id = i.id
       WHERE ia2.asset_id = ? ORDER BY i.updated_at DESC`,
      id,
    );

    res.json({
      node,
      connections: connections.map((c) => ({
        link_id: Number(c.link_id),
        kind: c.kind,
        utilization: Number(c.utilization),
        suspicious: Boolean(c.suspicious),
        peer: { id: Number(c.peer_id), hostname: c.peer_hostname, kind: c.peer_kind, status: c.peer_status },
      })),
      vulns: vulns.map((v) => ({ ...v, patch_available: Boolean(v.patch_available) })),
      events,
      incidents,
    });
  }),
);

networkRouter.get(
  "/surface",
  ah(async (_req, res) => {
    const db = getDb();
    const rows = qAll<{ hostname: string; ip: string; exposed_services: string }>(
      db,
      "SELECT hostname, ip, exposed_services FROM assets WHERE internet_facing = 1 ORDER BY criticality DESC",
    );

    const services: SurfaceService[] = [];
    for (const r of rows) {
      for (const s of jsonArr<{ port: number; proto: "tcp" | "udp"; service: string }>(r.exposed_services)) {
        services.push({ hostname: r.hostname, ip: r.ip, port: s.port, proto: s.proto, service: s.service });
      }
    }

    const payload: SurfacePayload = {
      internet_facing_count: rows.length,
      exposed_service_count: services.length,
      services,
      external_links: qGet<{ n: number }>(db, "SELECT COUNT(*) AS n FROM network_links WHERE kind = 'internet'")!.n,
      vpn_endpoints: qGet<{ n: number }>(db, "SELECT COUNT(*) AS n FROM assets WHERE kind = 'vpn'")!.n,
    };
    res.json(payload);
  }),
);
// Asset delete for test cleanup and for analysts retiring a host record.
// Child rows are removed first because the schema does not cascade from
// assets to every reference (security_events keeps its history by nulling).
networkRouter.delete(
  "/assets/:id(\\d+)",
  requireRole("admin", "analyst"),
  ah(async (req, res) => {
    const db = getDb();
    const id = vId(req.params.id);
    const existing = qGet<{ id: number; hostname: string }>(db, "SELECT id, hostname FROM assets WHERE id = ?", id);
    if (!existing) throw new AppError(404, "Asset not found", "not_found");
    db.exec("BEGIN");
    try {
      db.prepare("DELETE FROM asset_vulnerabilities WHERE asset_id = ?").run(id);
      db.prepare("DELETE FROM network_links WHERE source = ? OR target = ?").run(id, id);
      db.prepare("DELETE FROM incident_assets WHERE asset_id = ?").run(id);
      db.prepare("UPDATE security_events SET dest_asset_id = NULL WHERE dest_asset_id = ?").run(id);
      db.prepare("DELETE FROM assets WHERE id = ?").run(id);
      db.exec("COMMIT");
    } catch (err) {
      db.exec("ROLLBACK");
      throw err;
    }
    audit(db, {
      actor: req.user!.username,
      action: "asset_delete",
      entityType: "asset",
      entityId: id,
      detail: existing.hostname,
    });
    res.status(204).end();
  }),
);
