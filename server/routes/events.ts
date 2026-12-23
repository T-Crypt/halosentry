import { Router } from "express";
import { getDb, qAll } from "../db.js";
import { ah } from "../errors.js";
import { qEnum, qInt, qStr } from "../validate.js";
import type { SecurityEvent } from "@shared/types";

export const eventsRouter = Router();

eventsRouter.get(
  "/",
  ah(async (req, res) => {
    const db = getDb();
    const sp = new URLSearchParams(req.url.split("?")[1] ?? "");
    const limit = qInt(sp, "limit", { min: 1, max: 200, fallback: 50, label: "limit" })!;
    const severity = qEnum(sp, "severity", ["critical", "high", "medium", "low", "info"] as const);
    const category = qStr(sp, "category", 60);

    const where: string[] = [];
    const params: (string | number)[] = [];
    if (severity) {
      where.push("e.severity = ?");
      params.push(severity);
    }
    if (category) {
      where.push("e.category = ?");
      params.push(category);
    }
    const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";

    const rows = qAll<SecurityEvent>(
      db,
      `SELECT e.id, e.ts, e.category, e.severity, e.source_ip, a.hostname AS dest_hostname, e.message, e.count
       FROM security_events e LEFT JOIN assets a ON a.id = e.dest_asset_id
       ${whereSql} ORDER BY e.ts DESC LIMIT ?`,
      ...params,
      limit,
    );

    res.json({ items: rows, limit });
  }),
);