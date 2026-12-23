import { Router } from "express";
import { getDb, qAll } from "../db.js";
import { ah } from "../errors.js";
import { qInt } from "../validate.js";

export const auditRouter = Router();

interface AuditRow {
  id: number;
  ts: string;
  actor: string;
  action: string;
  entity_type: string;
  entity_id: number | null;
  detail: string | null;
  before_value: string | null;
  after_value: string | null;
}

auditRouter.get(
  "/",
  ah(async (req, res) => {
    const sp = new URLSearchParams(req.url.split("?")[1] ?? "");
    const limit = qInt(sp, "limit", { min: 1, max: 200, fallback: 50, label: "limit" })!;
    const rows = qAll<AuditRow>(getDb(), "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", limit);
    res.json({ items: rows, limit });
  }),
);