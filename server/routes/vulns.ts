import { Router } from "express";
import { getDb, qAll, qGet } from "../db.js";
import { audit } from "../audit.js";
import { ah, AppError } from "../errors.js";
import { requireRole } from "../auth.js";
import { qEnum, qInt, qStr, vEnum, vId, vStr } from "../validate.js";
import type { VulnStatus, Vulnerability, VulnSummary } from "@shared/types";

export const vulnsRouter = Router();

const STATUSES: readonly VulnStatus[] = ["open", "in_progress", "patched", "accepted"] as const;
const SEVERITIES = ["critical", "high", "medium", "low"] as const;

interface VulnRow extends Omit<Vulnerability, "patch_available" | "affected_count"> {
  patch_available: number;
  affected_count: number;
}

function toVuln(row: VulnRow): Vulnerability {
  return {
    id: row.id,
    cve: row.cve,
    product: row.product,
    cvss: row.cvss,
    severity: row.severity,
    exploit: row.exploit,
    patch_available: Boolean(row.patch_available),
    status: row.status,
    published: row.published,
    description: row.description,
    remediation: row.remediation,
    affected_count: row.affected_count,
  };
}

const VULN_SELECT = `
  SELECT v.*, (SELECT COUNT(*) FROM asset_vulnerabilities av WHERE av.vulnerability_id = v.id) AS affected_count
  FROM vulnerabilities v`;

vulnsRouter.get(
  "/",
  ah(async (req, res) => {
    const db = getDb();
    const sp = new URLSearchParams(req.url.split("?")[1] ?? "");
    const q = qStr(sp, "q", 120)?.toLowerCase();
    const severity = qEnum(sp, "severity", SEVERITIES);
    const status = qEnum(sp, "status", STATUSES);
    const exploit = qEnum(sp, "exploit", ["none", "poc", "weaponized"] as const);
    const limit = qInt(sp, "limit", { min: 1, max: 200, fallback: 60, label: "limit" })!;
    const offset = qInt(sp, "offset", { min: 0, fallback: 0, label: "offset" })!;

    const where: string[] = [];
    const params: (string | number)[] = [];
    if (q) {
      where.push("(LOWER(v.cve) LIKE ? OR LOWER(v.product) LIKE ? OR LOWER(v.description) LIKE ?)");
      const like = `%${q}%`;
      params.push(like, like, like);
    }
    if (severity) {
      where.push("v.severity = ?");
      params.push(severity);
    }
    if (status) {
      where.push("v.status = ?");
      params.push(status);
    }
    if (exploit) {
      where.push("v.exploit = ?");
      params.push(exploit);
    }
    const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";

    const total = qGet<{ n: number }>(db, `SELECT COUNT(*) AS n FROM vulnerabilities v ${whereSql}`, ...params)!.n;

    const rows = qAll<VulnRow>(
      db,
      `${VULN_SELECT} ${whereSql} ORDER BY v.cvss DESC, v.published DESC LIMIT ? OFFSET ?`,
      ...params,
      limit,
      offset,
    );

    res.json({ items: rows.map(toVuln), total, limit, offset });
  }),
);

vulnsRouter.get(
  "/summary",
  ah(async (_req, res) => {
    const db = getDb();
    const rows = qAll<{ severity: string; status: string; n: number }>(
      db,
      "SELECT severity, status, COUNT(*) AS n FROM vulnerabilities GROUP BY severity, status",
    );
    const count = (fn: (r: { severity: string; status: string }) => boolean) =>
      rows.filter(fn).reduce((s, r) => s + r.n, 0);

    const mean = qGet<{ m: number | null }>(db, "SELECT AVG(cvss) AS m FROM vulnerabilities WHERE status IN ('open','in_progress')")!.m;

    const summary: VulnSummary = {
      total: count(() => true),
      open: count((r) => r.status === "open"),
      in_progress: count((r) => r.status === "in_progress"),
      patched: count((r) => r.status === "patched"),
      accepted: count((r) => r.status === "accepted"),
      open_by_severity: {
        critical: count((r) => r.severity === "critical" && (r.status === "open" || r.status === "in_progress")),
        high: count((r) => r.severity === "high" && (r.status === "open" || r.status === "in_progress")),
        medium: count((r) => r.severity === "medium" && (r.status === "open" || r.status === "in_progress")),
        low: count((r) => r.severity === "low" && (r.status === "open" || r.status === "in_progress")),
      },
      mean_cvss_open: mean ? Math.round(mean * 100) / 100 : 0,
      weaponized_open: qGet<{ n: number }>(
        db,
        "SELECT COUNT(*) AS n FROM vulnerabilities WHERE exploit = 'weaponized' AND status IN ('open','in_progress')",
      )!.n,
    };
    res.json(summary);
  }),
);

vulnsRouter.get(
  "/:id(\\d+)",
  ah(async (req, res) => {
    const db = getDb();
    const id = vId(req.params.id);
    const row = qGet<VulnRow>(db, `${VULN_SELECT} WHERE v.id = ?`, id);
    if (!row) throw new AppError(404, "Vulnerability not found", "not_found");

    const assets = qAll<Record<string, unknown>>(
      db,
      `SELECT a.* FROM assets a JOIN asset_vulnerabilities av ON av.asset_id = a.id
       WHERE av.vulnerability_id = ? ORDER BY a.criticality DESC, a.hostname`,
      id,
    );

    res.json({ ...toVuln(row), affected_assets: assets });
  }),
);

// Analysts and admins can move a vulnerability through its lifecycle.
vulnsRouter.patch(
  "/:id(\\d+)",
  requireRole("admin", "analyst"),
  ah(async (req, res) => {
    const db = getDb();
    const id = vId(req.params.id);
    const body = (req.body ?? {}) as Record<string, unknown>;
    const status = vEnum(body.status, STATUSES, "status");
    const note = body.note !== undefined ? vStr(body.note, { max: 500, label: "note" }) : undefined;

    const existing = qGet<{ id: number; status: VulnStatus }>(db, "SELECT id, status FROM vulnerabilities WHERE id = ?", id);
    if (!existing) throw new AppError(404, "Vulnerability not found", "not_found");

    db.prepare("UPDATE vulnerabilities SET status = ?, updated_at = ? WHERE id = ?").run(status, new Date().toISOString(), id);
    audit(db, {
      actor: req.user?.username ?? "unknown",
      action: "vuln_status",
      entityType: "vulnerability",
      entityId: id,
      detail: note ?? null,
      before: existing.status,
      after: status,
    });
    const row = qGet<VulnRow>(db, `${VULN_SELECT} WHERE v.id = ?`, id)!;
    res.json(toVuln(row));
  }),
);