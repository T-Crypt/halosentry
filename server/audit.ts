import type { DatabaseSync } from "node:sqlite";

export interface AuditEntry {
  actor: string;
  action: string;
  entityType: string;
  entityId?: number | null;
  detail?: string | null;
  before?: string | null;
  after?: string | null;
}

/**
 * Append one row to the cross-entity audit log. Incident-scoped history lives
 * in incident_timeline; this table answers "who changed what, anywhere".
 */
export function audit(db: DatabaseSync, entry: AuditEntry): void {
  db.prepare(
    `INSERT INTO audit_log (ts, actor, action, entity_type, entity_id, detail, before_value, after_value)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    new Date().toISOString(),
    entry.actor,
    entry.action,
    entry.entityType,
    entry.entityId ?? null,
    entry.detail ?? null,
    entry.before ?? null,
    entry.after ?? null,
  );
}