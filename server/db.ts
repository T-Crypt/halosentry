import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import fs from "node:fs";
import path from "node:path";
import { config } from "./config.js";
import { seed } from "./seed.js";

let db: DatabaseSync | null = null;

export function initDb(): DatabaseSync {
  if (db) return db;
  const file = path.resolve(config.dbPath);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  db = new DatabaseSync(file);
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec("PRAGMA foreign_keys = ON;");
  db.exec(fs.readFileSync(new URL("./schema.sql", import.meta.url), "utf8"));
  migrate(db);
  const { n } = qGet<{ n: number }>(db, "SELECT COUNT(*) AS n FROM users") ?? { n: 0 };
  if (n === 0) {
    console.log("[halosentry] empty database, seeding synthetic data...");
    seed(db);
    console.log("[halosentry] seed complete");
  }
  return db;
}

export function getDb(): DatabaseSync {
  if (!db) throw new Error("database not initialized");
  return db;
}

/** Additive migrations for databases created before a column or table existed. */
function migrate(db: DatabaseSync): void {
  const assetCols = qAll<{ name: string }>(db, "PRAGMA table_info(assets)").map((c) => c.name);
  if (!assetCols.includes("source")) {
    db.exec("ALTER TABLE assets ADD COLUMN source TEXT NOT NULL DEFAULT 'seed'");
  }
  if (!assetCols.includes("quarantined")) {
    db.exec("ALTER TABLE assets ADD COLUMN quarantined INTEGER NOT NULL DEFAULT 0");
  }
  const scenCols = qAll<{ name: string }>(db, "PRAGMA table_info(sandbox_scenarios)").map((c) => c.name);
  if (!scenCols.includes("status")) {
    db.exec("ALTER TABLE sandbox_scenarios ADD COLUMN status TEXT NOT NULL DEFAULT 'active'");
  }
  if (!scenCols.includes("revert_json")) {
    db.exec("ALTER TABLE sandbox_scenarios ADD COLUMN revert_json TEXT");
  }
}

/** Parse a JSON column defensively; bad JSON degrades to an empty array. */
export function jsonArr<T>(value: unknown): T[] {
  if (typeof value !== "string") return [];
  try {
    const parsed = JSON.parse(value);
    return Array.isArray(parsed) ? (parsed as T[]) : [];
  } catch {
    return [];
  }
}

// Typed query helpers. node:sqlite returns loosely-typed rows; these give
// call sites honest types without repeating `as unknown as T` everywhere.

export function qGet<T>(db: DatabaseSync, sql: string, ...params: SQLInputValue[]): T | undefined {
  return db.prepare(sql).get(...params) as T | undefined;
}

export function qAll<T>(db: DatabaseSync, sql: string, ...params: SQLInputValue[]): T[] {
  return db.prepare(sql).all(...params) as T[];
}