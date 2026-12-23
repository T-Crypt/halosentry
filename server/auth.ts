import { createHash, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import type { Request, Response } from "express";
import type { Role, SessionUser } from "@shared/types";
import { config } from "./config.js";
import { getDb, qGet } from "./db.js";
import { audit } from "./audit.js";
import { AppError } from "./errors.js";

declare module "express-serve-static-core" {
  interface Request {
    user?: SessionUser;
  }
}

// --- password hashing (scrypt, per-user salt) ---

export function hashPassword(password: string, salt: string): string {
  return scryptSync(password, salt, 64).toString("hex");
}

export function verifyPassword(password: string, salt: string, hash: string): boolean {
  try {
    const candidate = scryptSync(password, salt, 64);
    const expected = Buffer.from(hash, "hex");
    return candidate.length === expected.length && timingSafeEqual(candidate, expected);
  } catch {
    return false;
  }
}

// --- sessions ---

function tokenHash(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

export function createSession(res: Response, userId: number): SessionUser {
  const token = randomBytes(32).toString("hex");
  const expires = new Date(Date.now() + config.sessionTtlMs).toISOString();
  getDb()
    .prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
    .run(tokenHash(token), userId, expires);
  const user = qGet<SessionUser>(getDb(), "SELECT id, username, display_name, role FROM users WHERE id = ?", userId)!;
  res.setHeader("Set-Cookie", serializeCookie(config.cookieName, token, expires));
  audit(getDb(), { actor: user.username, action: "login", entityType: "session", entityId: user.id, detail: "session created" });
  return user;
}

export function clearSession(req: Request, res: Response): void {
  const token = readCookie(req, config.cookieName);
  if (token) {
    const owner = qGet<{ username: string }>(
      getDb(),
      "SELECT u.username FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
      tokenHash(token),
    );
    getDb().prepare("DELETE FROM sessions WHERE token_hash = ?").run(tokenHash(token));
    audit(getDb(), { actor: owner?.username ?? "anonymous", action: "logout", entityType: "session" });
  }
  res.setHeader("Set-Cookie", serializeCookie(config.cookieName, "", "Thu, 01 Jan 1970 00:00:00 GMT"));
}

export function currentUser(req: Request): SessionUser | null {
  const token = readCookie(req, config.cookieName);
  if (!token) return null;
  const row = qGet<SessionUser & { expires_at: string }>(
    getDb(),
    `SELECT u.id, u.username, u.display_name, u.role, s.expires_at
     FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ?`,
    tokenHash(token),
  );
  if (!row) return null;
  if (Date.parse(row.expires_at) < Date.now()) {
    getDb().prepare("DELETE FROM sessions WHERE token_hash = ?").run(tokenHash(token));
    return null;
  }
  return { id: row.id, username: row.username, display_name: row.display_name, role: row.role };
}

function serializeCookie(name: string, value: string, expires: string): string {
  // Secure flag only in production; dev runs over plain HTTP on localhost.
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  return `${name}=${value}; Path=/; HttpOnly; SameSite=Lax${secure}; Expires=${expires}; Max-Age=86400`;
}

export function readCookie(req: Request, name: string): string | null {
  const header = req.headers.cookie;
  if (!header) return null;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    if (part.slice(0, idx).trim() === name) {
      const value = part.slice(idx + 1).trim();
      // Only accept hex tokens; bounds the lookup key.
      return /^[a-f0-9]{64}$/.test(value) ? value : null;
    }
  }
  return null;
}

// --- middleware ---

export function requireAuth(req: Request, _res: Response, next: (err?: unknown) => void): void {
  const user = currentUser(req);
  if (!user) {
    next(new AppError(401, "Authentication required", "unauthorized"));
    return;
  }
  req.user = user;
  next();
}

export function requireRole(...roles: Role[]) {
  return (req: Request, _res: Response, next: (err?: unknown) => void): void => {
    if (!req.user) {
      next(new AppError(401, "Authentication required", "unauthorized"));
      return;
    }
    if (!roles.includes(req.user.role)) {
      next(new AppError(403, `Requires role: ${roles.join(" or ")}`, "forbidden"));
      return;
    }
    next();
  };
}

// --- login rate limiting (in-memory; use Redis for multi-instance) ---

const attempts = new Map<string, { count: number; resetAt: number }>();

export function rateLimitLogin(key: string): void {
  const now = Date.now();
  const entry = attempts.get(key);
  if (!entry || entry.resetAt < now) {
    attempts.set(key, { count: 1, resetAt: now + 5 * 60_000 });
    return;
  }
  entry.count += 1;
  if (entry.count > 12) {
    throw new AppError(429, "Too many login attempts, try again in a few minutes", "rate_limited");
  }
  if (attempts.size > 10_000) attempts.clear();
}

export function resetLoginLimit(key: string): void {
  attempts.delete(key);
}