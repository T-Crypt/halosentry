import { Router } from "express";
import { getDb, qAll, qGet } from "../db.js";
import { ah } from "../errors.js";
import { computePosture } from "../posture.js";
import type { DailyMetric, DashboardSummary, SecurityEvent, ThreatSummary, TimelineBucket } from "@shared/types";

export const dashboardRouter = Router();

interface AssetAgg {
  total: number;
  online: number;
  offline: number;
  degraded: number;
  mean_risk: number;
}

interface VulnGroup {
  severity: string;
  status: string;
  n: number;
}

interface LinkAgg {
  avg_util: number;
  saturated: number;
  suspicious: number;
}

interface TopThreatRow {
  id: number;
  name: string;
  severity: ThreatSummary["severity"];
  status: ThreatSummary["status"];
  campaign: string;
  first_seen: string;
  last_seen: string;
  actor_id: number | null;
  actor_name: string | null;
  actor_alias: string | null;
  actor_sophistication: number | null;
  ioc_count: number;
}

dashboardRouter.get(
  "/summary",
  ah(async (_req, res) => {
    const db = getDb();

    const assets = qGet<AssetAgg>(
      db,
      `SELECT COUNT(*) AS total,
              SUM(CASE WHEN status='online' THEN 1 ELSE 0 END) AS online,
              SUM(CASE WHEN status='offline' THEN 1 ELSE 0 END) AS offline,
              SUM(CASE WHEN status='degraded' THEN 1 ELSE 0 END) AS degraded,
              AVG(risk_score) AS mean_risk
       FROM assets WHERE kind != 'external'`,
    )!;

    const vulnRows = qAll<VulnGroup>(db, "SELECT severity, status, COUNT(*) AS n FROM vulnerabilities GROUP BY severity, status");
    const vulnCount = (severity: string, statuses: string[]) =>
      vulnRows.filter((r) => r.severity === severity && statuses.includes(r.status)).reduce((s, r) => s + r.n, 0);
    const criticalOpen = vulnCount("critical", ["open", "in_progress"]);
    const highOpen = vulnCount("high", ["open", "in_progress"]);

    const openIncidents = qGet<{ n: number }>(db, "SELECT COUNT(*) AS n FROM incidents WHERE status != 'resolved'")!.n;
    const activeThreats = qGet<{ n: number }>(db, "SELECT COUNT(*) AS n FROM threats WHERE status IN ('active','contained')")!.n;

    const links = qGet<LinkAgg>(
      db,
      `SELECT AVG(utilization) AS avg_util,
              SUM(CASE WHEN utilization > 0.85 THEN 1 ELSE 0 END) AS saturated,
              SUM(suspicious) AS suspicious
       FROM network_links`,
    )!;

    // --- posture score (formula lives in server/posture.ts, unit-tested) ---
    const { score, factors } = computePosture({
      criticalOpen,
      highOpen,
      openIncidents,
      offlineAssets: assets.offline,
      degradedAssets: assets.degraded,
      meanRisk: assets.mean_risk,
    });

    const metrics = qAll<DailyMetric>(db, "SELECT * FROM daily_metrics ORDER BY date DESC LIMIT 90").reverse();
    const weekAgo = metrics.find((m) => m.date === isoDate(Date.now() - 7 * 86_400_000));
    const delta7d = weekAgo ? Math.round((score - weekAgo.posture) * 10) / 10 : 0;
    const trend30d = metrics.slice(-30).map((m) => m.posture);

    // --- 48h severity timeline ---
    const start = Date.now() - 48 * 3_600_000;
    const buckets: TimelineBucket[] = Array.from({ length: 48 }, (_, i) => ({
      hour: new Date(start + i * 3_600_000).toISOString(),
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    }));
    const eventRows = qAll<{ ts: string; severity: string }>(
      db,
      "SELECT ts, severity FROM security_events WHERE ts >= ?",
      new Date(start).toISOString(),
    );
    for (const e of eventRows) {
      const idx = Math.floor((Date.parse(e.ts) - start) / 3_600_000);
      if (idx >= 0 && idx < 48 && e.severity in buckets[idx]) {
        buckets[idx][e.severity as keyof Omit<TimelineBucket, "hour">] += 1;
      }
    }

    // --- risk distribution ---
    const riskBands = qGet<Record<string, number>>(
      db,
      `SELECT
         SUM(CASE WHEN risk_score >= 75 THEN 1 ELSE 0 END) AS critical,
         SUM(CASE WHEN risk_score >= 50 AND risk_score < 75 THEN 1 ELSE 0 END) AS high,
         SUM(CASE WHEN risk_score >= 25 AND risk_score < 50 THEN 1 ELSE 0 END) AS medium,
         SUM(CASE WHEN risk_score < 25 THEN 1 ELSE 0 END) AS low
       FROM assets WHERE kind != 'external'`,
    )!;
    const riskDistribution = [
      { band: "Critical", count: riskBands.critical ?? 0 },
      { band: "High", count: riskBands.high ?? 0 },
      { band: "Medium", count: riskBands.medium ?? 0 },
      { band: "Low", count: riskBands.low ?? 0 },
    ];

    // --- recent events ---
    const recentEvents = qAll<SecurityEvent>(
      db,
      `SELECT e.id, e.ts, e.category, e.severity, e.source_ip, a.hostname AS dest_hostname, e.message, e.count
       FROM security_events e LEFT JOIN assets a ON a.id = e.dest_asset_id
       ORDER BY e.ts DESC LIMIT 14`,
    );

    // --- top threats ---
    const topThreatRows = qAll<TopThreatRow>(
      db,
      `SELECT t.id, t.name, t.severity, t.status, t.campaign, t.first_seen, t.last_seen,
              ta.id AS actor_id, ta.name AS actor_name, ta.alias AS actor_alias, ta.sophistication AS actor_sophistication,
              (SELECT COUNT(*) FROM indicators i WHERE i.threat_id = t.id) AS ioc_count
       FROM threats t LEFT JOIN threat_actors ta ON ta.id = t.actor_id
       WHERE t.status IN ('active','contained')
       ORDER BY CASE t.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, t.last_seen DESC
       LIMIT 5`,
    );

    const last = metrics[metrics.length - 1];
    const prev = metrics[metrics.length - 8] ?? metrics[0];

    const summary: DashboardSummary = {
      posture: {
        score: Math.round(score * 10) / 10,
        delta_7d: delta7d,
        grade: score >= 80 ? "Protected" : score >= 65 ? "Stable" : score >= 50 ? "Elevated" : "At risk",
        factors,
        trend_30d: trend30d,
      },
      kpis: {
        active_threats: activeThreats,
        active_threats_delta: last.threats_active - prev.threats_active,
        active_threats_series: metrics.slice(-14).map((m) => m.threats_active),
        critical_vulns: criticalOpen,
        critical_vulns_delta: last.vulns_critical_open - prev.vulns_critical_open,
        critical_vulns_series: metrics.slice(-14).map((m) => m.vulns_critical_open),
        endpoints_online: assets.online,
        endpoints_total: assets.total,
        endpoints_series: metrics.slice(-14).map((m) => m.endpoints_online),
        open_incidents: openIncidents,
        open_incidents_delta: last.incidents_open - prev.incidents_open,
        open_incidents_series: metrics.slice(-14).map((m) => m.incidents_open),
      },
      network_health: {
        score: Math.round(clamp(100 - links.avg_util * 40 - links.saturated * 3 - assets.degraded * 2.5 - assets.offline * 1.5, 0, 100) * 10) / 10,
        status:
          links.saturated > 6 || assets.offline > 3 ? "Impaired" : links.saturated > 1 || assets.degraded > 1 ? "Degraded" : "Operational",
        avg_utilization: Math.round(links.avg_util * 1000) / 1000,
        saturated_links: links.saturated,
        suspicious_links: links.suspicious,
        degraded_assets: assets.degraded,
      },
      risk_distribution: riskDistribution,
      timeline: buckets,
      trends: metrics,
      recent_events: recentEvents,
      top_threats: topThreatRows.map((t) => ({
        id: t.id,
        name: t.name,
        severity: t.severity,
        status: t.status,
        campaign: t.campaign,
        actor: t.actor_id
          ? { id: t.actor_id, name: t.actor_name ?? "", alias: t.actor_alias ?? "", sophistication: t.actor_sophistication ?? 0 }
          : null,
        technique_count: 0,
        first_seen: t.first_seen,
        last_seen: t.last_seen,
        ioc_count: t.ioc_count,
      })),
    };

    res.json(summary);
  }),
);

function isoDate(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10);
}

function clamp(v: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, v));
}