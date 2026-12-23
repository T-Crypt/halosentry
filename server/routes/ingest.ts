import { Router } from "express";
import { getDb, qAll, qGet } from "../db.js";
import { ah, AppError } from "../errors.js";
import { audit } from "../audit.js";
import { requireRole } from "../auth.js";
import { applyIngest, parseScanBody, type IngestPayload } from "../ingest.js";
import { vId, vStr } from "../validate.js";
import type { IngestRun } from "@shared/types";

export const ingestRouter = Router();

interface RunRow {
  id: number;
  started_at: string;
  finished_at: string;
  format: IngestRun["format"];
  source: string;
  actor: string;
  hosts_total: number;
  hosts_new: number;
  hosts_updated: number;
  services_seen: number;
  cves_seen: number;
  cves_new: number;
  links_new: number;
  status: IngestRun["status"];
  summary: string;
}

function runFromRow(row: RunRow): IngestRun {
  return {
    id: Number(row.id),
    started_at: row.started_at,
    finished_at: row.finished_at,
    format: row.format,
    source: row.source,
    actor: row.actor,
    hosts_total: Number(row.hosts_total),
    hosts_new: Number(row.hosts_new),
    hosts_updated: Number(row.hosts_updated),
    services_seen: Number(row.services_seen),
    cves_seen: Number(row.cves_seen),
    cves_new: Number(row.cves_new),
    links_new: Number(row.links_new),
    status: row.status,
    summary: row.summary,
  };
}

ingestRouter.get(
  "/runs",
  ah(async (_req, res) => {
    const rows = qAll<RunRow>(getDb(), "SELECT * FROM ingest_runs ORDER BY id DESC LIMIT 50");
    res.json({ items: rows.map(runFromRow) });
  }),
);

ingestRouter.post(
  "/scan",
  requireRole("admin", "analyst"),
  ah(async (req, res) => {
    const db = getDb();
    const actor = req.user!.username;
    const source =
      typeof req.query.source === "string"
        ? vStr(req.query.source, { max: 200, label: "source" })
        : typeof req.body === "object" && req.body !== null && typeof (req.body as Record<string, unknown>).source === "string"
          ? vStr((req.body as Record<string, unknown>).source, { max: 200, label: "source" })
          : undefined;
    const contentType = String(req.headers["content-type"] ?? "");

    let payload: IngestPayload;
    try {
      payload = parseScanBody(req.body, contentType);
    } catch (err) {
      // Record the failed attempt so the UI can show why the upload was rejected.
      const format = contentType.includes("xml") ? "nmap-xml" : "json";
      db.prepare(
        `INSERT INTO ingest_runs (started_at, finished_at, format, source, actor,
           hosts_total, hosts_new, hosts_updated, services_seen, cves_seen, cves_new, links_new, status, summary)
         VALUES (?, ?, ?, ?, ?, 0, 0, 0, 0, 0, 0, 0, 'error', ?)`,
      ).run(new Date().toISOString(), new Date().toISOString(), format, source ?? "upload", actor, err instanceof Error ? err.message : String(err));
      throw err;
    }

    const result = applyIngest(payload, actor, source ?? "");
    const run = qGet<RunRow>(db, "SELECT * FROM ingest_runs WHERE id = ?", result.runId)!;
    res.status(201).json({
      run: runFromRow(run),
      new_assets: result.newAssets,
      new_cves: result.newCves,
      posture_after: result.postureAfter,
    });
  }),
);
// Run delete for test cleanup: removes the run row only. The hosts and CVEs
// the run touched stay and are cleaned up through their own delete routes.
ingestRouter.delete(
  "/runs/:id(\\d+)",
  requireRole("admin"),
  ah(async (req, res) => {
    const db = getDb();
    const id = vId(req.params.id);
    const existing = qGet<{ id: number; source: string }>(db, "SELECT id, source FROM ingest_runs WHERE id = ?", id);
    if (!existing) throw new AppError(404, "Ingest run not found", "not_found");
    db.prepare("DELETE FROM ingest_runs WHERE id = ?").run(id);
    audit(db, {
      actor: req.user!.username,
      action: "ingest_run_delete",
      entityType: "ingest_run",
      entityId: id,
      detail: existing.source,
    });
    res.status(204).end();
  }),
);
