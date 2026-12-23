import { Router } from "express";
import { randomBytes } from "node:crypto";
import type { Role } from "@shared/types";
import { getDb } from "../db.js";
import { audit } from "../audit.js";
import { ah, AppError } from "../errors.js";
import { vId, vStr } from "../validate.js";
import {
  createSession,
  currentUser,
  clearSession,
  hashPassword,
  rateLimitLogin,
  resetLoginLimit,
  verifyPassword,
} from "../auth.js";

export const authRouter = Router();

authRouter.post(
  "/login",
  ah(async (req, res) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const username = vStr(body.username, { min: 2, max: 64, label: "username" }).toLowerCase();
    const password = vStr(body.password, { min: 4, max: 128, label: "password" });

    const key = `${req.ip}:${username}`;
    rateLimitLogin(key);

    const row = getDb()
      .prepare("SELECT id, password_hash, salt FROM users WHERE username = ?")
      .get(username) as { id: number; password_hash: string; salt: string } | undefined;

    // Constant-ish work whether or not the user exists.
    const ok = row ? verifyPassword(password, row.salt, row.password_hash) : false;
    if (!row || !ok) {
      audit(getDb(), { actor: username, action: "login_failed", entityType: "session", detail: "invalid credentials" });
      throw new AppError(401, "Invalid username or password", "invalid_credentials");
    }
    resetLoginLimit(key);
    const user = createSession(res, row.id);
    res.json({ user });
  }),
);

authRouter.post(
  "/logout",
  ah(async (req, res) => {
    clearSession(req, res);
    res.status(204).end();
  }),
);

authRouter.get(
  "/me",
  ah(async (req, res) => {
    const user = currentUser(req);
    if (!user) throw new AppError(401, "Authentication required", "unauthorized");
    res.json({ user });
  }),
);

// Admin-only user management.
export const usersRouter = Router();

usersRouter.get(
  "/",
  ah(async (_req, res) => {
    const rows = getDb()
      .prepare("SELECT id, username, display_name, role, created_at FROM users ORDER BY id")
      .all();
    res.json({ users: rows });
  }),
);

usersRouter.post(
  "/",
  ah(async (req, res) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const username = vStr(body.username, { min: 2, max: 64, label: "username" }).toLowerCase();
    const displayName = vStr(body.display_name, { min: 2, max: 80, label: "display_name" });
    const password = vStr(body.password, { min: 8, max: 128, label: "password" });
    const role = vStr(body.role, { label: "role" }) as Role;
    if (!["admin", "analyst", "viewer"].includes(role)) {
      throw new AppError(400, "role must be admin, analyst or viewer", "bad_request");
    }
    if (!/^[a-z0-9._-]+$/.test(username)) {
      throw new AppError(400, "username may contain a-z, 0-9, dot, dash, underscore", "bad_request");
    }
    const salt = randomBytes(16).toString("hex");
    try {
      const info = getDb()
        .prepare("INSERT INTO users (username, display_name, role, password_hash, salt) VALUES (?, ?, ?, ?, ?)")
        .run(username, displayName, role, hashPassword(password, salt), salt);
      const newId = Number(info.lastInsertRowid);
      audit(getDb(), {
        actor: req.user?.username ?? "unknown",
        action: "user_create",
        entityType: "user",
        entityId: newId,
        detail: `role=${role}`,
        after: username,
      });
      res.status(201).json({ id: newId, username, display_name: displayName, role });
    } catch (err) {
      // node:sqlite surfaces constraint violations as ERR_SQLITE_ERROR with a
      // descriptive message; treat any UNIQUE failure as a conflict.
      if (/UNIQUE constraint failed/i.test((err as Error).message ?? "")) {
        throw new AppError(409, "Username already exists", "conflict");
      }
      throw err;
    }
  }),
);

usersRouter.delete(
  "/:id(\\d+)",
  ah(async (req, res) => {
    const db = getDb();
    const id = vId(req.params.id);
    const existing = db.prepare("SELECT id, username FROM users WHERE id = ?").get(id) as
      | { id: number; username: string }
      | undefined;
    if (!existing) throw new AppError(404, "User not found", "not_found");
    // Sessions cascade on delete; the audit trail keeps the deletion.
    db.prepare("DELETE FROM users WHERE id = ?").run(id);
    audit(db, {
      actor: req.user?.username ?? "unknown",
      action: "user_delete",
      entityType: "user",
      entityId: id,
      detail: existing.username,
    });
    res.status(204).end();
  }),
);