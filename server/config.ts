import { randomBytes } from "node:crypto";

// Load .env if present (Node 20.12+). Missing file is fine: defaults apply.
try {
  process.loadEnvFile();
} catch {
  // no .env file
}

function requiredInProduction(name: string, fallback?: string): string {
  const value = process.env[name] ?? fallback;
  if (!value && process.env.NODE_ENV === "production") {
    console.error(`[halosentry] missing required env var ${name} (set it in .env)`);
    process.exit(1);
  }
  return value ?? "";
}

export const config = {
  port: Number(process.env.API_PORT ?? 8090),
  dbPath: process.env.DB_PATH ?? "server/data/halosentry.db",
  // In development without a secret we generate an ephemeral one (sessions do
  // not survive restarts). Production requires a real secret from the env.
  sessionSecret: requiredInProduction("SESSION_SECRET") || randomBytes(32).toString("hex"),
  sessionTtlMs: 24 * 60 * 60 * 1000,
  cookieName: "halosentry_session",
};