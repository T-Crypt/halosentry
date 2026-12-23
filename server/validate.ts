import { AppError } from "./errors.js";

type StrOpts = { min?: number; max?: number; label?: string };

export function vStr(value: unknown, opts: StrOpts = {}): string {
  if (typeof value !== "string") throw bad(opts.label ?? "value");
  const v = value.trim();
  if (opts.min !== undefined && v.length < opts.min) throw bad(`${opts.label ?? "value"} too short (min ${opts.min})`);
  if (opts.max !== undefined && v.length > opts.max) throw bad(`${opts.label ?? "value"} too long (max ${opts.max})`);
  return v;
}

export function vEnum<T extends string>(value: unknown, allowed: readonly T[], label = "value"): T {
  if (typeof value !== "string" || !allowed.includes(value as T)) {
    throw bad(`${label} must be one of: ${allowed.join(", ")}`);
  }
  return value as T;
}

export function vInt(value: unknown, opts: { min?: number; max?: number; label?: string; fallback?: number } = {}): number {
  if (value === undefined && opts.fallback !== undefined) return opts.fallback;
  const n = typeof value === "string" ? Number(value) : value;
  if (typeof n !== "number" || !Number.isInteger(n)) throw bad(opts.label ?? "value");
  if (opts.min !== undefined && n < opts.min) throw bad(`${opts.label ?? "value"} must be >= ${opts.min}`);
  if (opts.max !== undefined && n > opts.max) throw bad(`${opts.label ?? "value"} must be <= ${opts.max}`);
  return n;
}

export function vBool(value: unknown, label = "value"): boolean {
  if (typeof value === "boolean") return value;
  if (value === "true") return true;
  if (value === "false") return false;
  throw bad(label);
}

export function vId(value: unknown): number {
  return vInt(value, { min: 1, label: "id" });
}

/** Query param helpers: optional strings with sane length caps. */
export function qStr(sp: URLSearchParams, name: string, max = 200): string | undefined {
  const raw = sp.get(name);
  if (raw === null || raw === "") return undefined;
  if (raw.length > max) throw bad(`query param ${name} too long (max ${max})`);
  return raw;
}

export function qEnum<T extends string>(sp: URLSearchParams, name: string, allowed: readonly T[]): T | undefined {
  const raw = sp.get(name);
  if (raw === null || raw === "") return undefined;
  return vEnum(raw, allowed, `query param ${name}`);
}

export function qInt(
  sp: URLSearchParams,
  name: string,
  opts: { min?: number; max?: number; fallback?: number; label?: string } = {},
): number | undefined {
  const raw = sp.get(name);
  if (raw === null || raw === "") return opts.fallback;
  return vInt(raw, opts);
}

function bad(message: string): AppError {
  return new AppError(400, message, "bad_request");
}