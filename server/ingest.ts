// Scan ingestion: turn real scanner output (Nmap XML or structured JSON) into
// asset, link and vulnerability rows. The parser is hand-rolled on purpose:
// the runtime dependency list stays Express-only.
//
// Apply is upsert-only. Existing assets keep their ids, so incident_assets,
// asset_vulnerabilities and incident history stay intact across imports.

import { getDb, qAll, qGet } from "./db.js";
import { computePosture } from "./posture.js";
import { AppError } from "./errors.js";
import { vEnum, vInt, vStr } from "./validate.js";
import type { AssetKind, TopologyLink } from "@shared/types";

export interface IngestCve {
  id: string;
  cvss?: number;
}

export interface IngestService {
  port: number;
  proto: "tcp" | "udp";
  state: string;
  name: string;
  product: string;
  version: string;
  cves: IngestCve[];
}

export interface IngestHostLink {
  targetIp: string;
  kind: TopologyLink["kind"];
  suspicious: boolean;
}

export interface IngestHost {
  ip: string;
  hostname: string | null;
  mac: string | null;
  os: string | null;
  status: "up" | "down";
  services: IngestService[];
  cves: IngestCve[];
  hops: string[];
  links: IngestHostLink[];
}

export interface IngestPayload {
  format: "nmap-xml" | "json";
  scannedAt: string;
  source: string;
  hosts: IngestHost[];
}

export interface IngestSummary {
  hostsTotal: number;
  hostsNew: number;
  hostsUpdated: number;
  servicesSeen: number;
  cvesSeen: number;
  cvesNew: number;
  linksNew: number;
}

const LINK_KINDS: readonly TopologyLink["kind"][] = ["wired", "wifi", "vpn", "internet"];

const MAX_HOSTS = 500;
const MAX_SERVICES_PER_HOST = 64;
const MAX_HOPS_PER_HOST = 4;
const MAX_LINKS_PER_HOST = 32;
const MAX_BODY_BYTES = 8 * 1024 * 1024;

const CVE_RE = /CVE-\d{4}-\d{4,7}/g;

// --- pure helpers (unit-tested in tests/ingest.test.ts) ---

export function isPrivateIp(ip: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return true; // non-IPv4 counts as private; only public IPv4 is internet-facing
  const [a, b] = [Number(m[1]), Number(m[2])];
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true;
  return false;
}

/** Best-guess asset kind from the OS banner and observed services. */
export function kindFromServices(os: string | null, services: { port: number }[]): AssetKind {
  const ports = new Set(services.map((s) => s.port));
  const osL = (os ?? "").toLowerCase();
  if (ports.has(53)) return "dns";
  if ([3306, 5432, 1433, 1521, 7001].some((p) => ports.has(p))) return "database";
  if (ports.has(161)) return "switch";
  if (osL.includes("windows")) return "endpoint";
  if (ports.has(22) || ports.has(80) || ports.has(443)) return "server";
  if (osL.includes("linux")) return "server";
  return "workstation";
}

/** CVSS to the schema's severity enum. Unscored findings land at medium for triage. */
export function severityFromCvss(cvss: number): "critical" | "high" | "medium" | "low" {
  if (cvss >= 9) return "critical";
  if (cvss >= 7) return "high";
  if (cvss >= 4) return "medium";
  if (cvss > 0) return "low";
  return "medium";
}

/** Risk score for a freshly imported asset. Higher when public, down or carrying open CVEs. */
export function riskFromScan(input: {
  criticalCves: number;
  highCves: number;
  mediumCves: number;
  internetFacing: boolean;
  down: boolean;
}): number {
  const raw =
    15 +
    input.criticalCves * 12 +
    input.highCves * 6 +
    input.mediumCves * 2 +
    (input.internetFacing ? 10 : 0) +
    (input.down ? 8 : 0);
  return Math.max(0, Math.min(100, raw));
}

// --- Nmap XML parsing ---

function decodeEntities(text: string): string {
  return text
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, code: string) => String.fromCodePoint(Number(code)))
    .replace(/&amp;/g, "&");
}

function attr(tag: string, name: string): string | null {
  const m = new RegExp(`${name}="([^"]*)"`).exec(tag);
  return m ? decodeEntities(m[1]) : null;
}

function cveIdsIn(text: string): string[] {
  return [...new Set(text.match(CVE_RE) ?? [])];
}

/**
 * Pull CVE scores out of vulners-style script tables:
 * <table><elem key="id">CVE-...</elem><elem key="cvss">7.5</elem>...</table>.
 * Best effort; ids are captured by the generic scan even when this misses.
 */
function cveScoresIn(text: string): Record<string, number> {
  const out: Record<string, number> = {};
  for (const table of text.match(/<table\b[\s\S]*?<\/table>/g) ?? []) {
    const idText = /<elem\s+key="id"\s*>([^<]*)</.exec(table)?.[1];
    const cvssText = /<elem\s+key="cvss"\s*>([^<]*)</.exec(table)?.[1];
    if (!idText || !cvssText) continue;
    const id = /CVE-\d{4}-\d{4,7}/.exec(idText)?.[0];
    const score = Number(cvssText);
    if (id && Number.isFinite(score)) out[id] = Math.max(0, Math.min(10, score));
  }
  return out;
}

function applyScores(list: string[], scores: Record<string, number>): IngestCve[] {
  return list.map((id) => (scores[id] !== undefined ? { id, cvss: scores[id] } : { id }));
}

/** Parse Nmap nmaprun XML. Throws AppError(400) when no usable host is present. */
export function parseNmapXml(xml: string): IngestPayload {
  if (xml.length > MAX_BODY_BYTES) throw new AppError(413, "Scan payload too large (max 8 MB)", "too_large");
  if (!/<nmaprun[\s>]/.test(xml) && !/<host[\s>]/.test(xml)) {
    throw new AppError(400, "Not Nmap XML: no <nmaprun> or <host> element found", "bad_scan");
  }
  const hostBlocks = xml.match(/<host\b[\s\S]*?<\/host>/g) ?? [];
  const hosts: IngestHost[] = [];
  for (const block of hostBlocks) {
    const status = attr(/<status\b[^>]*>/.exec(block)?.[0] ?? "", "state") === "down" ? "down" : "up";

    let ip: string | null = null;
    let mac: string | null = null;
    for (const tag of block.match(/<address\b[^>]*\/?>/g) ?? []) {
      const type = attr(tag, "addrtype");
      if (type === "ipv4" && !ip) ip = attr(tag, "addr");
      // Nmap reports the MAC in addr= with addrtype="mac".
      if (type === "mac" && !mac) mac = attr(tag, "addr");
    }
    if (!ip) continue; // IPv6-only or malformed host blocks are skipped

    const hostnameBlock = /<hostnames>[\s\S]*?<\/hostnames>/.exec(block)?.[0] ?? "";
    const nameTag = /<name\b[^>]*>/.exec(hostnameBlock)?.[0];
    const hostname = nameTag ? attr(nameTag, "name") : null;

    const osName = attr(/<osmatch\b[^>]*>/.exec(block)?.[0] ?? "", "name");

    const portsBlock = /<ports[\s\S]*?<\/ports>/.exec(block)?.[0] ?? "";
    const services: IngestService[] = [];
    for (const portTag of portsBlock.match(/<port\b[^>]*>[\s\S]*?<\/port>/g) ?? []) {
      const portid = Number(attr(portTag.slice(0, portTag.indexOf(">")), "portid"));
      if (!Number.isInteger(portid) || portid <= 0 || portid > 65535) continue;
      const proto = attr(portTag.slice(0, portTag.indexOf(">")), "protocol") === "udp" ? "udp" : "tcp";
      const state = attr(/<state\b[^>]*>/.exec(portTag)?.[0] ?? "", "state") ?? "unknown";
      if (state !== "open" && state !== "open|filtered") continue;
      const serviceTag = /<service\b[^>]*\/?>/.exec(portTag)?.[0] ?? "";
      services.push({
        port: portid,
        proto: proto as "tcp" | "udp",
        state,
        name: attr(serviceTag, "name") ?? "",
        product: attr(serviceTag, "product") ?? "",
        version: attr(serviceTag, "version") ?? "",
        cves: applyScores(cveIdsIn(portTag), cveScoresIn(portTag)),
      });
      if (services.length >= MAX_SERVICES_PER_HOST) break;
    }

    const traceBlock = /<trace\b[\s\S]*?<\/trace>/.exec(block)?.[0] ?? "";
    const hops: string[] = [];
    for (const tag of traceBlock.match(/<hop\b[^>]*\/?>/g) ?? []) {
      const hopIp = attr(tag, "ip");
      if (hopIp && !hops.includes(hopIp)) hops.push(hopIp);
      if (hops.length >= MAX_HOPS_PER_HOST) break;
    }

    const rest = block.replace(portsBlock, "");
    hosts.push({
      ip,
      hostname,
      mac,
      os: osName,
      status,
      services,
      cves: applyScores(cveIdsIn(rest), cveScoresIn(rest)),
      hops,
      links: [],
    });
    if (hosts.length >= MAX_HOSTS) break;
  }
  if (hosts.length === 0) throw new AppError(400, "No usable hosts in scan: every <host> lacked an IPv4 address", "bad_scan");
  return { format: "nmap-xml", scannedAt: new Date().toISOString(), source: "", hosts };
}

// --- structured JSON parsing ---

const SCAN_VERSION = 1;

function cveList(value: unknown): IngestCve[] {
  if (!Array.isArray(value)) return [];
  const out: IngestCve[] = [];
  for (const v of value) {
    if (typeof v === "string") {
      const id = /CVE-\d{4}-\d{4,7}/.exec(v)?.[0];
      if (id && !out.some((c) => c.id === id)) out.push({ id });
    } else if (typeof v === "object" && v !== null) {
      const o = v as Record<string, unknown>;
      const id = /CVE-\d{4}-\d{4,7}/.exec(String(o.cve ?? o.id ?? ""))?.[0];
      if (!id || out.some((c) => c.id === id)) continue;
      const score = typeof o.cvss === "number" && Number.isFinite(o.cvss) ? Math.max(0, Math.min(10, o.cvss)) : undefined;
      out.push(score === undefined ? { id } : { id, cvss: score });
    }
  }
  return out;
}

export function parseJsonScan(input: unknown): IngestPayload {
  if (typeof input !== "object" || input === null) throw new AppError(400, "JSON scan must be an object", "bad_scan");
  const doc = input as Record<string, unknown>;
  if (doc.version !== undefined && doc.version !== SCAN_VERSION) {
    throw new AppError(400, `Unsupported scan format version ${String(doc.version)}`, "bad_scan");
  }
  const rawHosts = Array.isArray(doc.hosts) ? doc.hosts : [];
  if (rawHosts.length === 0) throw new AppError(400, "JSON scan has no hosts", "bad_scan");
  if (rawHosts.length > MAX_HOSTS) throw new AppError(400, `Too many hosts (max ${MAX_HOSTS})`, "too_large");

  const hosts: IngestHost[] = [];
  for (const raw of rawHosts.slice(0, MAX_HOSTS)) {
    if (typeof raw !== "object" || raw === null) throw new AppError(400, "Each host must be an object", "bad_scan");
    const h = raw as Record<string, unknown>;
    const ip = vStr(h.ip, { label: "host.ip" });
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip) && !ip.includes(":")) {
      throw new AppError(400, `host.ip is not an address: ${ip}`, "bad_scan");
    }
    const status = vEnum(h.status ?? "up", ["up", "down"] as const, "host.status");
    const services: IngestService[] = [];
    for (const rawSvc of (Array.isArray(h.services) ? h.services : []).slice(0, MAX_SERVICES_PER_HOST)) {
      if (typeof rawSvc !== "object" || rawSvc === null) throw new AppError(400, "Each service must be an object", "bad_scan");
      const s = rawSvc as Record<string, unknown>;
      services.push({
        port: vInt(s.port, { min: 1, max: 65535, label: "service.port" }),
        proto: vEnum(s.proto ?? "tcp", ["tcp", "udp"] as const, "service.proto"),
        state: vStr(s.state ?? "open", { max: 32, label: "service.state" }),
        name: vStr(s.name ?? "", { max: 64, label: "service.name" }),
        product: vStr(s.product ?? "", { max: 128, label: "service.product" }),
        version: vStr(s.version ?? "", { max: 64, label: "service.version" }),
        cves: cveList(s.cves),
      });
    }
    const links: IngestHostLink[] = [];
    for (const rawLink of (Array.isArray(h.links) ? h.links : []).slice(0, MAX_LINKS_PER_HOST)) {
      if (typeof rawLink !== "object" || rawLink === null) throw new AppError(400, "Each link must be an object", "bad_scan");
      const l = rawLink as Record<string, unknown>;
      links.push({
        targetIp: vStr(l.target_ip ?? l.targetIp, { label: "link.target_ip" }),
        kind: vEnum(l.kind ?? "wired", LINK_KINDS, "link.kind"),
        suspicious: l.suspicious === true,
      });
    }
    hosts.push({
      ip,
      hostname: typeof h.hostname === "string" && h.hostname ? vStr(h.hostname, { max: 128, label: "host.hostname" }) : null,
      mac: typeof h.mac === "string" && h.mac ? h.mac : null,
      os: typeof h.os === "string" && h.os ? vStr(h.os, { max: 128, label: "host.os" }) : null,
      status,
      services,
      cves: cveList(h.cves),
      hops: [],
      links,
    });
  }
  const scannedAt = typeof doc.scanned_at === "string" ? doc.scanned_at : new Date().toISOString();
  const source = typeof doc.source === "string" ? vStr(doc.source, { max: 200, label: "source" }) : "";
  return { format: "json", scannedAt, source, hosts };
}

/** Accept a whole JSON body or a { xml: "..." } wrapper around Nmap XML. */
export function parseScanBody(body: unknown, contentType: string): IngestPayload {
  const ct = contentType.toLowerCase();
  if (ct.includes("xml")) {
    if (typeof body !== "string") throw new AppError(400, "XML scan body was not parsed as text", "bad_scan");
    return parseNmapXml(body);
  }
  if (typeof body === "string") {
    const trimmed = body.trim();
    if (trimmed.startsWith("<")) return parseNmapXml(body);
    try {
      body = JSON.parse(trimmed);
    } catch {
      throw new AppError(400, "Body is neither JSON nor XML", "bad_scan");
    }
  }
  if (typeof body === "object" && body !== null && typeof (body as Record<string, unknown>).xml === "string") {
    return parseNmapXml((body as Record<string, unknown>).xml as string);
  }
  return parseJsonScan(body);
}

// --- apply ---

export interface ApplyResult extends IngestSummary {
  runId: number;
  newAssets: { id: number; hostname: string; ip: string; kind: AssetKind }[];
  newCves: string[];
  postureAfter: number;
}

type Db = ReturnType<typeof getDb>;

interface AssetRow {
  id: number;
  hostname: string;
}

function lastId(res: unknown): number {
  return Number((res as { lastInsertRowid: bigint | number }).lastInsertRowid);
}

/**
 * Upsert a parsed scan. Assets are matched by IP first, then hostname, so ids
 * are stable and incident history survives. Returns per-run counters.
 */
export function applyIngest(payload: IngestPayload, actor: string, source: string): ApplyResult {
  const db = getDb();
  const now = new Date().toISOString();
  const sourceName = source || payload.source || (payload.format === "nmap-xml" ? "nmap-xml upload" : "json upload");

  const runId = lastId(
    db
      .prepare(
        `INSERT INTO ingest_runs (started_at, finished_at, format, source, actor,
           hosts_total, hosts_new, hosts_updated, services_seen, cves_seen, cves_new, links_new, status, summary)
         VALUES (?, ?, ?, ?, ?, 0, 0, 0, 0, 0, 0, 0, 'error', 'run in progress')`,
      )
      .run(now, now, payload.format, sourceName, actor),
  );

  try {
    db.exec("BEGIN");
    const summary: IngestSummary = {
      hostsTotal: payload.hosts.length,
      hostsNew: 0,
      hostsUpdated: 0,
      servicesSeen: 0,
      cvesSeen: 0,
      cvesNew: 0,
      linksNew: 0,
    };
    const newAssets: ApplyResult["newAssets"] = [];
    const newCves: string[] = [];
    const vulnEvents: { severity: "critical" | "high"; ip: string; message: string }[] = [];

    for (const host of payload.hosts) {
      const asset = findOrCreateAsset(db, host, payload.scannedAt, summary, newAssets);

      // CVE exposure: host-level findings plus per-service findings.
      const hostCves = [...new Map([...host.cves, ...host.services.flatMap((s) => s.cves)].map((c) => [c.id, c])).values()];
      for (const cve of hostCves) {
        summary.cvesSeen += 1;
        const cvss = cve.cvss ?? 0;
        const vuln = upsertVulnerability(db, cve.id, cvss, host, payload.scannedAt, sourceName, newCves);
        db.prepare("INSERT OR IGNORE INTO asset_vulnerabilities (vulnerability_id, asset_id) VALUES (?, ?)").run(vuln.id, asset.id);
        if (vuln.isNew && (vuln.severity === "critical" || vuln.severity === "high")) {
          vulnEvents.push({
            severity: vuln.severity,
            ip: host.ip,
            message: `Scan import linked ${cve.id} (${vuln.severity}) to ${asset.hostname}`,
          });
        }
      }
      db.prepare("UPDATE assets SET risk_score = ? WHERE id = ?").run(recomputeRisk(db, asset.id, host), asset.id);

      // Topology: explicit links from JSON plus traceroute hops from Nmap.
      for (const link of linkTargetsFor(db, host, newAssets)) {
        const dup = qGet<{ n: number }>(
          db,
          "SELECT COUNT(*) AS n FROM network_links WHERE (source = ? AND target = ?) OR (source = ? AND target = ?)",
          asset.id,
          link.targetId,
          link.targetId,
          asset.id,
        )!;
        if (dup.n > 0) continue;
        db.prepare(
          `INSERT INTO network_links (source, target, kind, bandwidth_mbps, utilization, suspicious)
           VALUES (?, ?, ?, 1000, 0.4, ?)`,
        ).run(asset.id, link.targetId, link.kind, link.suspicious ? 1 : 0);
        summary.linksNew += 1;
      }
    }

    // Live feed and audit trail for the run.
    db.prepare(
      `INSERT INTO security_events (ts, category, severity, source_ip, dest_asset_id, message, count)
       VALUES (?, 'ingest', 'info', 'import', NULL, ?, 1)`,
    ).run(
      now,
      `Scan import "${sourceName}": ${summary.hostsNew} new hosts, ${summary.hostsUpdated} updated, ` +
        `${summary.servicesSeen} services, ${summary.cvesNew} new CVE links, ${summary.linksNew} new links`,
    );
    for (const ev of vulnEvents.slice(0, 20)) {
      db.prepare(
        `INSERT INTO security_events (ts, category, severity, source_ip, dest_asset_id, message, count)
         SELECT ?, 'vuln', ?, ?, id, ?, 1 FROM assets WHERE ip = ?`,
      ).run(now, ev.severity, ev.ip, ev.message, ev.ip);
    }
    db.prepare(
      `INSERT INTO audit_log (ts, actor, action, entity_type, entity_id, detail)
       VALUES (?, ?, 'ingest.run', 'scan_run', ?, ?)`,
    ).run(now, actor, runId, `${sourceName}: ${summary.hostsTotal} hosts, ${summary.cvesSeen} CVEs, ${summary.linksNew} links`);

    db.prepare(
      `UPDATE ingest_runs SET finished_at = ?, hosts_total = ?, hosts_new = ?, hosts_updated = ?,
        services_seen = ?, cves_seen = ?, cves_new = ?, links_new = ?, status = 'ok', summary = ?
       WHERE id = ?`,
    ).run(
      new Date().toISOString(),
      summary.hostsTotal,
      summary.hostsNew,
      summary.hostsUpdated,
      summary.servicesSeen,
      summary.cvesSeen,
      summary.cvesNew,
      summary.linksNew,
      `imported ${summary.hostsTotal} hosts from ${sourceName}`,
      runId,
    );
    db.exec("COMMIT");

    return { ...summary, runId, newAssets, newCves, postureAfter: currentPosture(db) };
  } catch (err) {
    try {
      db.exec("ROLLBACK");
    } catch {
      // rollback of an already-closed transaction is fine
    }
    db.prepare("UPDATE ingest_runs SET finished_at = ?, status = 'error', summary = ? WHERE id = ?").run(
      new Date().toISOString(),
      err instanceof Error ? err.message : String(err),
      runId,
    );
    throw err;
  }
}

function findOrCreateAsset(
  db: Db,
  host: IngestHost,
  scannedAt: string,
  summary: IngestSummary,
  newAssets: ApplyResult["newAssets"],
): AssetRow {
  const existing =
    qGet<AssetRow>(db, "SELECT id, hostname FROM assets WHERE ip = ?", host.ip) ??
    (host.hostname ? qGet<AssetRow>(db, "SELECT id, hostname FROM assets WHERE hostname = ?", host.hostname) : undefined);

  const openServices = host.services.filter((s) => s.state === "open" || s.state === "open|filtered");
  const exposedJson = JSON.stringify(openServices.map((s) => ({ port: s.port, proto: s.proto, service: s.name || "unknown" })));
  const status = host.status === "up" ? "online" : "offline";

  if (existing) {
    db.prepare(
      `UPDATE assets SET os = COALESCE(NULLIF(?, ''), os), status = ?, last_seen = ?, exposed_services = ?, source = 'scan' WHERE id = ?`,
    ).run(host.os ?? "", status, scannedAt, exposedJson, existing.id);
    summary.hostsUpdated += 1;
    return existing;
  }

  const hostname = host.hostname ?? host.ip;
  const kind = kindFromServices(host.os, host.services);
  const internetFacing = !isPrivateIp(host.ip) && openServices.length > 0;
  const id = lastId(
    db
      .prepare(
        `INSERT INTO assets (hostname, ip, kind, os, status, criticality, risk_score, agent_version, patch_level,
          internet_facing, exposed_services, last_seen, source)
         VALUES (?, ?, ?, ?, ?, 3, ?, 'scan-import', 'unknown', ?, ?, ?, 'scan')`,
      )
      .run(
        hostname,
        host.ip,
        kind,
        host.os ?? "unknown",
        status,
        riskFromScan({
          criticalCves: 0,
          highCves: 0,
          mediumCves: 0,
          internetFacing,
          down: host.status === "down",
        }),
        internetFacing ? 1 : 0,
        exposedJson,
        scannedAt,
      ),
  );
  summary.hostsNew += 1;
  newAssets.push({ id, hostname, ip: host.ip, kind });
  return { id, hostname };
}

interface VulnUpsert {
  id: number;
  severity: "critical" | "high" | "medium" | "low";
  isNew: boolean;
}

function upsertVulnerability(
  db: Db,
  cve: string,
  cvss: number,
  host: IngestHost,
  scannedAt: string,
  sourceName: string,
  newCves: string[],
): VulnUpsert {
  const existing = qGet<{ id: number; severity: "critical" | "high" | "medium" | "low" }>(
    db,
    "SELECT id, severity FROM vulnerabilities WHERE cve = ?",
    cve,
  );
  if (existing) return { id: existing.id, severity: existing.severity, isNew: false };

  const severity = severityFromCvss(cvss);
  const svc = host.services.find((s) => s.cves.some((c) => c.id === cve));
  const product = svc?.product || svc?.name || host.os || "unknown";
  const id = lastId(
    db
      .prepare(
        `INSERT INTO vulnerabilities (cve, product, cvss, severity, exploit, patch_available, status, published, description, remediation)
         VALUES (?, ?, ?, ?, 'none', 0, 'open', ?, ?, ?)`,
      )
      .run(
        cve,
        `${product}${svc?.version ? ` ${svc.version}` : ""}`,
        cvss,
        severity,
        scannedAt,
        cvss > 0
          ? `Reported by scan import (${sourceName}) against ${host.ip} at CVSS ${cvss}.`
          : `Reported by scan import (${sourceName}) against ${host.ip}. CVSS not supplied by the scanner; triage and rescore.`,
        "Review the vendor advisory, patch or mitigate, then set the vulnerability status.",
      ),
  );
  newCves.push(cve);
  return { id, severity, isNew: true };
}

function recomputeRisk(db: Db, assetId: number, host: IngestHost): number {
  const counts =
    qGet<{ critical: number | null; high: number | null; medium: number | null }>(
      db,
      `SELECT SUM(CASE WHEN v.severity = 'critical' THEN 1 ELSE 0 END) AS critical,
              SUM(CASE WHEN v.severity = 'high' THEN 1 ELSE 0 END) AS high,
              SUM(CASE WHEN v.severity = 'medium' THEN 1 ELSE 0 END) AS medium
       FROM asset_vulnerabilities av JOIN vulnerabilities v ON v.id = av.vulnerability_id
       WHERE av.asset_id = ? AND v.status IN ('open','in_progress')`,
      assetId,
    ) ?? { critical: 0, high: 0, medium: 0 };
  const row = qGet<{ internet_facing: number; status: string }>(db, "SELECT internet_facing, status FROM assets WHERE id = ?", assetId);
  return riskFromScan({
    criticalCves: Number(counts.critical ?? 0),
    highCves: Number(counts.high ?? 0),
    mediumCves: Number(counts.medium ?? 0),
    internetFacing: row ? row.internet_facing === 1 : !isPrivateIp(host.ip),
    down: row ? row.status === "offline" : host.status === "down",
  });
}

/**
 * Resolve link targets (explicit JSON links plus traceroute hops) to asset ids,
 * creating router assets for hops the scan never reported as hosts. Created
 * placeholders are reported through `newAssets` so callers see every row the
 * run added, not just the scanned hosts.
 */
function linkTargetsFor(
  db: Db,
  host: IngestHost,
  newAssets: ApplyResult["newAssets"],
): { targetId: number; kind: TopologyLink["kind"]; suspicious: boolean }[] {
  const wanted: { targetIp: string; kind: TopologyLink["kind"]; suspicious: boolean }[] = [
    ...host.links,
    ...host.hops
      .filter((ip) => !host.links.some((l) => l.targetIp === ip))
      .map((ip) => ({ targetIp: ip, kind: "wired" as const, suspicious: false })),
  ];
  const out: { targetId: number; kind: TopologyLink["kind"]; suspicious: boolean }[] = [];
  for (const w of wanted) {
    let target = qGet<AssetRow>(db, "SELECT id, hostname FROM assets WHERE ip = ?", w.targetIp);
    if (!target) {
      const id = lastId(
        db
          .prepare(
            `INSERT INTO assets (hostname, ip, kind, os, status, criticality, risk_score, agent_version, patch_level,
               internet_facing, exposed_services, last_seen, source)
             VALUES (?, ?, 'router', 'unknown', 'online', 2, 15, 'scan-import', 'unknown', 0, '[]', ?, 'scan')`,
          )
          .run(w.targetIp, w.targetIp, new Date().toISOString()),
      );
      newAssets.push({ id, hostname: w.targetIp, ip: w.targetIp, kind: "router" });
      target = { id, hostname: w.targetIp };
    }
    if (out.some((o) => o.targetId === target!.id)) continue;
    out.push({ targetId: target.id, kind: w.kind, suspicious: w.suspicious });
  }
  return out;
}

/** Current posture score, using the same pure formula the dashboard uses. */
export function currentPosture(db: Db): number {
  const rows = qAll<{ severity: string; status: string; n: number }>(
    db,
    "SELECT severity, status, COUNT(*) AS n FROM vulnerabilities GROUP BY severity, status",
  );
  const open = (sev: string) =>
    rows.filter((r) => r.severity === sev && (r.status === "open" || r.status === "in_progress")).reduce((s, r) => s + r.n, 0);
  const agg = qGet<{ offline: number; degraded: number; mean: number | null }>(
    db,
    `SELECT SUM(CASE WHEN status = 'offline' THEN 1 ELSE 0 END) AS offline,
            SUM(CASE WHEN status = 'degraded' THEN 1 ELSE 0 END) AS degraded,
            AVG(risk_score) AS mean
     FROM assets WHERE kind != 'external'`,
  ) ?? { offline: 0, degraded: 0, mean: null };
  const incidents = qGet<{ n: number }>(db, "SELECT COUNT(*) AS n FROM incidents WHERE status != 'resolved'")!;
  return computePosture({
    criticalOpen: open("critical"),
    highOpen: open("high"),
    openIncidents: incidents.n,
    offlineAssets: Number(agg.offline ?? 0),
    degradedAssets: Number(agg.degraded ?? 0),
    meanRisk: agg.mean ?? 0,
  }).score;
}