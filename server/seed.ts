import type { DatabaseSync } from "node:sqlite";
import { hashPassword } from "./auth.js";
import type { AssetKind, MitreTechnique, Severity } from "@shared/types";

// Deterministic PRNG so every install gets the same demo dataset.
function mulberry32(seed: number) {
  let a = seed;
  return function () {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const rnd = mulberry32(0x5eed15);
const pick = <T,>(arr: readonly T[]): T => arr[Math.floor(rnd() * arr.length)];
const int = (min: number, max: number) => Math.floor(rnd() * (max - min + 1)) + min;
const chance = (p: number) => rnd() < p;

const NOW = Date.now();
const DAY = 86_400_000;
const HOUR = 3_600_000;
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const daysAgo = (d: number, hourJitter = true) =>
  iso(NOW - d * DAY - (hourJitter ? int(0, 23) * HOUR : 0));

// --- MITRE technique catalog (real IDs, fictional usage) ---

const T = {
  t1190: { id: "T1190", name: "Exploit Public-Facing Application", tactic: "Initial Access" },
  t1566: { id: "T1566", name: "Phishing", tactic: "Initial Access" },
  t1078: { id: "T1078", name: "Valid Accounts", tactic: "Initial Access" },
  t1133: { id: "T1133", name: "External Remote Services", tactic: "Initial Access" },
  t1203: { id: "T1203", name: "Exploitation for Client Execution", tactic: "Initial Access" },
  t1195: { id: "T1195", name: "Supply Chain Compromise", tactic: "Initial Access" },
  t1059: { id: "T1059", name: "Command and Scripting Interpreter", tactic: "Execution" },
  t1053: { id: "T1053", name: "Scheduled Task/Job", tactic: "Execution" },
  t1055: { id: "T1055", name: "Process Injection", tactic: "Defense Evasion" },
  t1547: { id: "T1547", name: "Boot or Logon Autostart Execution", tactic: "Persistence" },
  t1003: { id: "T1003", name: "OS Credential Dumping", tactic: "Credential Access" },
  t1110: { id: "T1110", name: "Brute Force", tactic: "Credential Access" },
  t1021: { id: "T1021", name: "Remote Services", tactic: "Lateral Movement" },
  t1027: { id: "T1027", name: "Obfuscated Files or Information", tactic: "Defense Evasion" },
  t1070: { id: "T1070", name: "Indicator Removal", tactic: "Defense Evasion" },
  t1562: { id: "T1562", name: "Impair Defenses", tactic: "Defense Evasion" },
  t1071: { id: "T1071", name: "Application Layer Protocol", tactic: "Command and Control" },
  t1041: { id: "T1041", name: "Exfiltration Over C2 Channel", tactic: "Exfiltration" },
  t1486: { id: "T1486", name: "Data Encrypted for Impact", tactic: "Impact" },
} satisfies Record<string, MitreTechnique>;

// --- assets ---

interface AssetSpec {
  hostname: string;
  ip: string;
  kind: AssetKind;
  os: string;
  criticality: number;
  internetFacing?: boolean;
  services?: { port: number; proto: "tcp" | "udp"; service: string }[];
}

const assetSpecs: AssetSpec[] = [
  { hostname: "external-internet", ip: "203.0.113.0", kind: "external", os: "—", criticality: 3 },
  { hostname: "c2-relay-7", ip: "198.51.100.23", kind: "external", os: "unknown", criticality: 1 },
  { hostname: "fw-edge-01", ip: "10.20.0.1", kind: "firewall", os: "PAN-OS 11.2", criticality: 5, internetFacing: true, services: [{ port: 443, proto: "tcp", service: "https-mgmt" }] },
  { hostname: "fw-core-01", ip: "10.20.1.1", kind: "firewall", os: "pfSense 24.03", criticality: 5 },
  { hostname: "rtr-isp-01", ip: "10.20.0.254", kind: "router", os: "Junos 23.4", criticality: 4, internetFacing: true },
  { hostname: "sw-core-01", ip: "10.20.1.11", kind: "switch", os: "Arista EOS 4.31", criticality: 4 },
  { hostname: "sw-core-02", ip: "10.20.1.12", kind: "switch", os: "Arista EOS 4.31", criticality: 4 },
  { hostname: "sw-acc-01", ip: "10.20.10.11", kind: "switch", os: "Arista EOS 4.30", criticality: 2 },
  { hostname: "sw-acc-02", ip: "10.20.10.12", kind: "switch", os: "Arista EOS 4.30", criticality: 2 },
  { hostname: "sw-acc-03", ip: "10.20.10.13", kind: "switch", os: "Arista EOS 4.30", criticality: 2 },
  { hostname: "sw-acc-04", ip: "10.20.10.14", kind: "switch", os: "MikroTik RouterOS 7.15", criticality: 2 },
  { hostname: "dns-01", ip: "10.20.2.53", kind: "dns", os: "Unbound 1.21", criticality: 4, services: [{ port: 53, proto: "udp", service: "dns" }] },
  { hostname: "dns-02", ip: "10.20.2.54", kind: "dns", os: "Unbound 1.21", criticality: 4, services: [{ port: 53, proto: "udp", service: "dns" }] },
  { hostname: "bastion-01", ip: "10.20.3.10", kind: "bastion", os: "Ubuntu 24.04 LTS", criticality: 5, internetFacing: true, services: [{ port: 22, proto: "tcp", service: "ssh" }] },
  { hostname: "vpn-01", ip: "10.20.3.20", kind: "vpn", os: "WireGuard 1.0.20260219", criticality: 4, internetFacing: true, services: [{ port: 51820, proto: "udp", service: "wireguard" }] },
  { hostname: "srv-web-01", ip: "10.20.5.11", kind: "server", os: "Alpine 3.21 / nginx 1.27", criticality: 4, internetFacing: true, services: [{ port: 443, proto: "tcp", service: "https" }] },
  { hostname: "srv-web-02", ip: "10.20.5.12", kind: "server", os: "Alpine 3.21 / nginx 1.27", criticality: 4, internetFacing: true, services: [{ port: 443, proto: "tcp", service: "https" }] },
  { hostname: "srv-app-01", ip: "10.20.6.21", kind: "server", os: "Debian 12", criticality: 4 },
  { hostname: "srv-app-02", ip: "10.20.6.22", kind: "server", os: "Debian 12", criticality: 4 },
  { hostname: "srv-app-03", ip: "10.20.6.23", kind: "server", os: "Debian 12", criticality: 3 },
  { hostname: "srv-mail-01", ip: "10.20.7.10", kind: "server", os: "Ubuntu 24.04 / Stalwart 0.4", criticality: 4, internetFacing: true, services: [{ port: 25, proto: "tcp", service: "smtp" }, { port: 443, proto: "tcp", service: "https" }] },
  { hostname: "srv-ci-01", ip: "10.20.8.10", kind: "server", os: "Ubuntu 24.04", criticality: 3 },
  { hostname: "srv-backup-01", ip: "10.20.8.20", kind: "server", os: "TrueNAS 24.10", criticality: 3 },
  { hostname: "srv-file-01", ip: "10.20.8.21", kind: "server", os: "Rocky 9.5 / Samba 4.21", criticality: 3 },
  { hostname: "k8s-ctl-01", ip: "10.20.9.11", kind: "server", os: "Flatcar 20260201", criticality: 4 },
  { hostname: "k8s-ctl-02", ip: "10.20.9.12", kind: "server", os: "Flatcar 20260201", criticality: 4 },
  { hostname: "db-primary-01", ip: "10.20.4.31", kind: "database", os: "PostgreSQL 16.8", criticality: 5, services: [{ port: 5432, proto: "tcp", service: "postgres" }] },
  { hostname: "db-replica-01", ip: "10.20.4.32", kind: "database", os: "PostgreSQL 16.8", criticality: 4 },
  { hostname: "db-analytics-01", ip: "10.20.4.41", kind: "database", os: "ClickHouse 25.3", criticality: 3 },
  { hostname: "cloud-gw-01", ip: "10.20.12.5", kind: "cloud", os: "Terraform-managed", criticality: 4, internetFacing: true, services: [{ port: 443, proto: "tcp", service: "api-gateway" }] },
  { hostname: "ws-fin-01", ip: "10.20.10.101", kind: "workstation", os: "Windows 11 24H2", criticality: 2 },
  { hostname: "ws-fin-02", ip: "10.20.10.102", kind: "workstation", os: "Windows 11 24H2", criticality: 2 },
  { hostname: "ws-fin-03", ip: "10.20.10.103", kind: "workstation", os: "Windows 11 23H2", criticality: 2 },
  { hostname: "ws-eng-01", ip: "10.20.10.111", kind: "workstation", os: "Ubuntu 24.04", criticality: 2 },
  { hostname: "ws-eng-02", ip: "10.20.10.112", kind: "workstation", os: "Ubuntu 24.04", criticality: 3 },
  { hostname: "ws-eng-03", ip: "10.20.10.113", kind: "workstation", os: "macOS 15.4", criticality: 2 },
  { hostname: "ws-eng-04", ip: "10.20.10.114", kind: "workstation", os: "Windows 11 24H2", criticality: 2 },
  { hostname: "ws-hr-01", ip: "10.20.10.121", kind: "workstation", os: "Windows 11 24H2", criticality: 2 },
  { hostname: "ws-exec-01", ip: "10.20.10.131", kind: "workstation", os: "macOS 15.4", criticality: 3 },
  { hostname: "ws-exec-02", ip: "10.20.10.132", kind: "workstation", os: "Windows 11 24H2", criticality: 3 },
  { hostname: "ep-sales-01", ip: "10.20.11.41", kind: "endpoint", os: "Windows 11 24H2", criticality: 2 },
  { hostname: "ep-sales-02", ip: "10.20.11.42", kind: "endpoint", os: "Windows 11 24H2", criticality: 2 },
  { hostname: "ep-sales-03", ip: "10.20.11.43", kind: "endpoint", os: "Windows 11 23H2", criticality: 2 },
  { hostname: "ep-sales-04", ip: "10.20.11.44", kind: "endpoint", os: "Windows 11 24H2", criticality: 2 },
  { hostname: "ep-remote-01", ip: "10.20.11.51", kind: "endpoint", os: "macOS 15.3", criticality: 2 },
  { hostname: "ep-remote-02", ip: "10.20.11.52", kind: "endpoint", os: "Windows 11 24H2", criticality: 2 },
  { hostname: "iot-cam-01", ip: "10.20.10.201", kind: "iot", os: "Hikvision DVW 5.7", criticality: 1 },
  { hostname: "iot-cam-02", ip: "10.20.10.202", kind: "iot", os: "Hikvision DVW 5.7", criticality: 1 },
  { hostname: "iot-print-01", ip: "10.20.10.211", kind: "iot", os: "HP FutureSmart 5", criticality: 1 },
  { hostname: "iot-badge-01", ip: "10.20.10.221", kind: "iot", os: "HID Global 2.9", criticality: 1 },
];

const agentVersions = ["4.2.1", "4.2.1", "4.2.0", "4.1.9", "4.3.0-rc1"];
const patchLevels = ["2026-12 cumulative", "2026-11 cumulative", "2026-10 cumulative", "partial"];

function assetStatus(kind: AssetKind): "online" | "offline" | "degraded" {
  if (kind === "external") return "online";
  const r = rnd();
  if (r < 0.9) return "online";
  if (r < 0.96) return "degraded";
  return "offline";
}

function riskScore(kind: AssetKind, criticality: number, status: string): number {
  let score = 8 + criticality * 6 + rnd() * 22;
  if (kind === "external") score = 40 + rnd() * 55;
  if (status === "degraded") score += 10;
  if (status === "offline") score += 6;
  if (kind === "iot") score += 8;
  return Math.min(98, Math.round(score * 10) / 10);
}

// --- threat actors ---

const actors = [
  {
    name: "Obsidian Vector",
    alias: "OVX",
    origin: "Eastern Europe (unconfirmed)",
    sophistication: 4,
    active: 1,
    firstSeenDays: 420,
    description:
      "Crime group running the Nightfall locker ecosystem. Known for double extortion, RDP intrusion sets and a leaked-access broker program. Operators reuse infrastructure across campaigns, which makes pivot tracking effective.",
  },
  {
    name: "Gray Meridian",
    alias: "GM-41",
    origin: "East Asia (unconfirmed)",
    sophistication: 5,
    active: 1,
    firstSeenDays: 610,
    description:
      "Espionage-leaning group targeting technology and research sectors. Custom tooling (SilverTongue, IronVessel), patient dwell times measured in months, and disciplined operational security including signed binaries and legitimate-cloud C2.",
  },
  {
    name: "Helix Collective",
    alias: "HX",
    origin: "South America",
    sophistication: 3,
    active: 1,
    firstSeenDays: 260,
    description:
      " financially motivated crew focused on credential stuffing, stealer logistics and initial-access brokering. Sells access to ransomware affiliates; low sophistication but high volume.",
  },
  {
    name: "Ashen Sable",
    alias: "SABLE",
    origin: "Multiple (anonymous)",
    sophistication: 2,
    active: 0,
    firstSeenDays: 800,
    description:
      "Hacktivist collective. Defacement and data-dump campaigns timed to public events. Tooling is borrowed (wipers, web shells) and infrastructure burns fast.",
  },
  {
    name: "Cobalt Mirage",
    alias: "MIRAGE",
    origin: "Central Asia (unconfirmed)",
    sophistication: 5,
    active: 1,
    firstSeenDays: 530,
    description:
      "Long-running APT-pattern group. StepsWraith implant, DNS tunneling fallback, and a habit of poisoning software update channels. Current activity centers on our VPN and identity provider.",
  },
];

// --- threats ---

interface ThreatSpec {
  name: string;
  actor: number; // index into actors, -1 for unknown
  severity: Severity;
  status: "active" | "contained" | "resolved" | "historical";
  campaign: string;
  techniques: MitreTechnique[];
  firstDays: number;
  lastDays: number;
  description: string;
}

const threatSpecs: ThreatSpec[] = [
  { name: "Mirage C2 beaconing cluster", actor: 4, severity: "critical", status: "active", campaign: "MIRAGE-2026-11", techniques: [T.t1071, T.t1027, T.t1070], firstDays: 26, lastDays: 0, description: "Periodic HTTPS beacons from engineering workstations to 198.51.100.23 with jittered 14-minute intervals and domain-fronted fallback. Beacon payload fingerprints match StepsWraith 3.x." },
  { name: "Nightfall locker deployment wave", actor: 0, severity: "critical", status: "contained", campaign: "OVX-2026-12", techniques: [T.t1486, T.t1059, T.t1027], firstDays: 12, lastDays: 2, description: "Attempted mass encryption on backup and file servers. Contained after isolation of srv-backup-01; encrypted share restored from immutable snapshots." },
  { name: "Gray Meridian spearphish wave", actor: 1, severity: "high", status: "active", campaign: "GM-41-Q4", techniques: [T.t1566, T.t1078, T.t1055], firstDays: 34, lastDays: 1, description: "Targeted phishing with weaponized project-invoice lures. Two mailboxes showed process injection into winword.exe within an hour of user interaction." },
  { name: "SteppeWraith implant campaign", actor: 4, severity: "critical", status: "active", campaign: "MIRAGE-2026-09", techniques: [T.t1078, T.t1133, T.t1070], firstDays: 95, lastDays: 3, description: "Valid-account access through external remote services followed by log clearing. Overlaps with the beaconing cluster; treat as one intrusion set." },
  { name: "IronVessel supply-chain probe", actor: 1, severity: "critical", status: "active", campaign: "GM-41-Q3", techniques: [T.t1195, T.t1078], firstDays: 61, lastDays: 8, description: "Compromised a build dependency used by srv-ci-01. Manifest hashes drifted for 9 days before detection; no downstream artifacts confirmed affected." },
  { name: "Helix credential stuffing burst", actor: 2, severity: "medium", status: "active", campaign: "HX-2026-12", techniques: [T.t1110, T.t1078], firstDays: 9, lastDays: 0, description: "Distributed low-and-slow credential stuffing against the auth gateway. 2,140 attempts, 61 successes, all accounts since rotated." },
  { name: "QuantumLoader dropper activity", actor: 0, severity: "high", status: "active", campaign: "OVX-2026-10", techniques: [T.t1203, T.t1059], firstDays: 48, lastDays: 4, description: "Client-side exploitation via a compromised ad network on two executive workstations. Loader staged before the Nightfall wave." },
  { name: "RaccoonO7 stealer logistics", actor: 2, severity: "medium", status: "active", campaign: "HX-2026-08", techniques: [T.t1003, T.t1041], firstDays: 120, lastDays: 6, description: "Credential-dumping and archive-and-exfil behavior on sales endpoints. Exfil volumes small but constant; three hosts re-imaged." },
  { name: "Blackout wiper incident", actor: 3, severity: "high", status: "historical", campaign: "SABLE-2026-05", techniques: [T.t1486, T.t1070], firstDays: 210, lastDays: 180, description: "Single-night defacement and wiper event during a public protest cycle. No persistence found; timeline fully reconstructed." },
  { name: "FogBank banking trojan", actor: 2, severity: "medium", status: "contained", campaign: "HX-2026-07", techniques: [T.t1055, T.t1041], firstDays: 150, lastDays: 110, description: "Browser-injecting trojan on two finance workstations.Contained via EDR rollback; sessions invalidated." },
  { name: "Nightfall first wave", actor: 0, severity: "high", status: "historical", campaign: "OVX-2026-03", techniques: [T.t1078, T.t1021], firstDays: 280, lastDays: 240, description: "Earlier OVX wave using leaked RDP credentials. Pre-dates current infrastructure; kept for pivot history." },
  { name: "DGADomainFlood noise", actor: -1, severity: "low", status: "historical", campaign: "unknown", techniques: [T.t1071], firstDays: 190, lastDays: 160, description: "High-volume DGA domain queries from a single subnet. Sinkholed; attributed to scanning noise rather than targeted activity." },
  { name: "SableDrip exfil channel", actor: 3, severity: "medium", status: "active", campaign: "SABLE-2026-11", techniques: [T.t1041, T.t1070], firstDays: 40, lastDays: 2, description: "Low-and-slow HTTPS exfil from the HR VLAN using rotated one-time URLs. Correlated with the credential stuffing burst." },
  { name: "Public-facing app exploit kit", actor: 0, severity: "high", status: "active", campaign: "OVX-2026-12", techniques: [T.t1190], firstDays: 18, lastDays: 1, description: "Automated exploitation attempts against the edge proxy and web tier. Two successful drops quarantined; WAF signature updated." },
  { name: "SilverTongue lateral movement", actor: 1, severity: "high", status: "contained", campaign: "GM-41-Q2", techniques: [T.t1055, T.t1547, T.t1021], firstDays: 170, lastDays: 130, description: "Injection-based lateral movement across the app tier with autostart persistence. Hosts rebuilt; detection rule promoted to blocking." },
  { name: "Brute force on bastion", actor: 2, severity: "medium", status: "resolved", campaign: "HX-2026-10", techniques: [T.t1110], firstDays: 70, lastDays: 66, description: "SSH brute force against bastion-01 from 40 sources. Key-only auth made it noise; fail2ban ban list published." },
];

// --- vulnerabilities (fictional products, realistic CVE-shaped IDs) ---

interface VulnSpec {
  product: string;
  cvss: number;
  exploit: "none" | "poc" | "weaponized";
  patchAvailable: boolean;
  status: "open" | "in_progress" | "patched" | "accepted";
  daysAgo: number;
  description: string;
  remediation: string;
}

const vulnSpecs: VulnSpec[] = [
  { product: "Helios Edge Proxy", cvss: 9.8, exploit: "weaponized", patchAvailable: true, status: "open", daysAgo: 11, description: "Unauthenticated request smuggling in the HTTP/2 multiplexer allows backend request desynchronization.", remediation: "Upgrade to 8.4.2; disable h2c on external listeners until patched." },
  { product: "NimbusAuth Gateway", cvss: 9.1, exploit: "poc", patchAvailable: true, status: "in_progress", daysAgo: 19, description: "SAML assertion signature wrapping allows authentication bypass with a forged response.", remediation: "Upgrade to 6.1.4 and re-import the IdP certificate." },
  { product: "AuroraCMS", cvss: 8.8, exploit: "weaponized", patchAvailable: true, status: "open", daysAgo: 6, description: "Authenticated template injection in the admin theme editor leads to remote code execution.", remediation: "Upgrade to 3.9.1; restrict theme editor to admin role." },
  { product: "VaultKey Secrets", cvss: 8.6, exploit: "poc", patchAvailable: true, status: "open", daysAgo: 24, description: "Race condition in lease renewal can return another namespace's secret to an unprivileged token.", remediation: "Upgrade to 2.7.0." },
  { product: "GridDB Server", cvss: 8.2, exploit: "none", patchAvailable: true, status: "patched", daysAgo: 41, description: "Heap overflow in the wire protocol parser during prepared-statement re-bind.", remediation: "Upgrade to 16.8.2 (already applied on db-primary-01)." },
  { product: "SkylineVPN Concentrator", cvss: 8.1, exploit: "poc", patchAvailable: true, status: "open", daysAgo: 15, description: "Pre-auth buffer overflow in the IKE fragment reassembly path.", remediation: "Upgrade to 12.3.1; enable fragment dropping at the edge firewall." },
  { product: "StreamForge Media", cvss: 7.8, exploit: "poc", patchAvailable: false, status: "open", daysAgo: 33, description: "SSRF in the playlist fetcher allows cloud metadata retrieval from internal ranges.", remediation: "Vendor fix pending; egress firewall rules limit metadata access." },
  { product: "FalconETL", cvss: 7.5, exploit: "none", patchAvailable: true, status: "in_progress", daysAgo: 28, description: "Path traversal in the connector archive importer writes outside the staging directory.", remediation: "Upgrade to 5.2.3." },
  { product: "PulseBoard Dashboards", cvss: 7.4, exploit: "none", patchAvailable: true, status: "open", daysAgo: 9, description: "Stored XSS in shared dashboard annotations executes in viewer contexts.", remediation: "Upgrade to 4.1.6." },
  { product: "QuarTerm EDR Agent", cvss: 7.1, exploit: "none", patchAvailable: true, status: "patched", daysAgo: 52, description: "Local privilege escalation via an insecure service binary path.", remediation: "Agent auto-update to 9.4.0 applied fleet-wide." },
  { product: "OrbitalAPI Gateway", cvss: 7.0, exploit: "poc", patchAvailable: true, status: "open", daysAgo: 17, description: "JWT algorithm confusion accepts a public key as an HMAC secret when kid header is attacker-controlled.", remediation: "Upgrade to 3.14.2; pin algorithm allowlist." },
  { product: "LedgerSync", cvss: 6.9, exploit: "none", patchAvailable: true, status: "open", daysAgo: 37, description: "Insecure deserialization of sync manifests allows object injection.", remediation: "Upgrade to 2.3.0." },
  { product: "BeaconMQ Broker", cvss: 6.8, exploit: "none", patchAvailable: true, status: "in_progress", daysAgo: 44, description: "Authorization bypass on topic ACLs for clients using anonymous SASL.", remediation: "Upgrade to 7.6.1; disable anonymous SASL." },
  { product: "MailWarden", cvss: 6.5, exploit: "none", patchAvailable: true, status: "patched", daysAgo: 58, description: "Attachment filename normalization flaw allows double-extension spoofing past quarantine rules.", remediation: "Upgrade to 5.0.9." },
  { product: "ForgeCI Runner", cvss: 6.4, exploit: "none", patchAvailable: true, status: "open", daysAgo: 21, description: "Pipeline logs leak environment variables of concurrent jobs on shared runners.", remediation: "Upgrade to 8.2.0; segregate runner pools." },
  { product: "KestrelDB", cvss: 6.3, exploit: "none", patchAvailable: true, status: "open", daysAgo: 26, description: "Denial of service via crafted range queries exhausting the connection pool.", remediation: "Upgrade to 4.4.2; set statement timeouts." },
  { product: "LumenCDN Edge", cvss: 6.1, exploit: "none", patchAvailable: false, status: "accepted", daysAgo: 63, description: "Cache poisoning through unkeyed headers on image transforms.", remediation: "Accepted risk: edge config strips the header; revisit next quarter." },
  { product: "Archivist Backup", cvss: 6.0, exploit: "none", patchAvailable: true, status: "patched", daysAgo: 70, description: "Restore operator can read arbitrary paths during catalog browse.", remediation: "Upgrade to 11.2.1." },
  { product: "SentryMesh Proxy", cvss: 5.8, exploit: "none", patchAvailable: true, status: "open", daysAgo: 30, description: "mTLS identity spoofing when peer certificates share a subject key id.", remediation: "Upgrade to 1.9.3." },
  { product: "CipherSync", cvss: 5.6, exploit: "none", patchAvailable: true, status: "in_progress", daysAgo: 48, description: "Weak RNG in the key rotation daemon produces predictable rotation schedules.", remediation: "Upgrade to 3.2.0." },
  { product: "DataWeaver", cvss: 5.4, exploit: "none", patchAvailable: true, status: "open", daysAgo: 35, description: "CSV formula injection in exported reports executes in spreadsheet contexts.", remediation: "Upgrade to 6.7.1; prefix-quote exported cells." },
  { product: "NightWatch IDS", cvss: 5.3, exploit: "none", patchAvailable: true, status: "patched", daysAgo: 66, description: "Alert fatigue bug duplicates high-severity events, hiding distinct incidents.", remediation: "Upgrade to 2.8.4." },
  { product: "NovaCache", cvss: 5.1, exploit: "none", patchAvailable: true, status: "open", daysAgo: 39, description: "Unauthenticated flush endpoint allows cache eviction storms.", remediation: "Upgrade to 9.1.2; bind admin port to loopback." },
  { product: "ZenShell Terminal", cvss: 4.9, exploit: "none", patchAvailable: true, status: "open", daysAgo: 45, description: "Web terminal session fixation after operator logout.", remediation: "Upgrade to 3.6.0." },
  { product: "Terraform Provider for CloudGW", cvss: 4.7, exploit: "none", patchAvailable: true, status: "patched", daysAgo: 75, description: "Provider writes plaintext credentials into plan files.", remediation: "Upgrade to 1.4.0; rotate exposed plan credentials." },
  { product: "PulseAgent", cvss: 4.4, exploit: "none", patchAvailable: true, status: "open", daysAgo: 50, description: "Agent check-in retries without jitter can stampede the collector after outages.", remediation: "Upgrade to 4.3.1." },
  { product: "PixelVault", cvss: 4.2, exploit: "none", patchAvailable: true, status: "accepted", daysAgo: 88, description: "Enumeration of object IDs via timing side channel on the share API.", remediation: "Accepted risk: IDs are 256-bit random." },
  { product: "TraceRail", cvss: 4.0, exploit: "none", patchAvailable: true, status: "open", daysAgo: 55, description: "Log ingestion accepts oversized frames, allowing memory exhaustion.", remediation: "Upgrade to 5.5.2." },
  { product: "Cloudbench CLI", cvss: 3.7, exploit: "none", patchAvailable: true, status: "patched", daysAgo: 82, description: "CLI stores refresh tokens with world-readable permissions in the home directory.", remediation: "Upgrade to 2.9.0." },
  { product: "VaultBox KMS", cvss: 3.5, exploit: "none", patchAvailable: true, status: "open", daysAgo: 60, description: "Audit log timestamps use local clock without NTP verification.", remediation: "Upgrade to 4.0.3; enforce chrony." },
  { product: "AuroraCMS", cvss: 2.6, exploit: "none", patchAvailable: true, status: "patched", daysAgo: 95, description: "Information disclosure of installation path in verbose error pages.", remediation: "Upgrade to 3.8.4." },
  { product: "Helios Edge Proxy", cvss: 2.1, exploit: "none", patchAvailable: true, status: "open", daysAgo: 68, description: "Server banner reveals exact version on 404 responses.", remediation: "Upgrade to 8.4.1; obscure banner." },
];

function severityForCvss(cvss: number): Severity {
  if (cvss >= 9) return "critical";
  if (cvss >= 7) return "high";
  if (cvss >= 4) return "medium";
  return "low";
}

// --- incidents ---

interface IncidentSpec {
  title: string;
  severity: Severity;
  status: "new" | "triaged" | "investigating" | "contained" | "resolved";
  assignee: string | null;
  threatIdx: number; // index into threatSpecs
  assets: string[]; // hostnames
  openedDaysAgo: number;
  description: string;
}

const incidentSpecs: IncidentSpec[] = [
  { title: "C2 beaconing from ws-eng-02 to c2-relay-7", severity: "critical", status: "investigating", assignee: "r.okafor", threatIdx: 0, assets: ["ws-eng-02", "dns-01", "c2-relay-7"], openedDaysAgo: 2, description: "EDR flagged periodic HTTPS beacons from ws-eng-02 to 198.51.100.23 every 14 minutes with jitter. DNS resolution path goes through dns-01. Host isolated pending memory capture; StepsWraith fingerprint under review." },
  { title: "Nightfall encryption attempt on srv-backup-01", severity: "critical", status: "contained", assignee: "m.lindqvist", threatIdx: 1, assets: ["srv-backup-01", "srv-file-01"], openedDaysAgo: 5, description: "Bulk file rename to .n8d observed on the backup share within 90 seconds. Isolation cut the spread; immutable snapshots intact. File server share restored and verified against checksums." },
  { title: "Credential stuffing against NimbusAuth", severity: "high", status: "investigating", assignee: "r.okafor", threatIdx: 5, assets: ["srv-app-01", "vpn-01"], openedDaysAgo: 3, description: "2,140 login attempts from 380 sources against the auth gateway over 36 hours. 61 succeeded; all affected accounts password-rotated and MFA-enrolled. Source distribution matches known stuffing infrastructure." },
  { title: "Suspicious scheduled task on srv-app-02", severity: "medium", status: "contained", assignee: "j.mereu", threatIdx: 14, assets: ["srv-app-02"], openedDaysAgo: 8, description: "Autostart entry pointing to a user-writable path executing a signed-but-unusual binary. Process injection into a service host confirmed. Host rebuilt from image; detection rule promoted to blocking." },
  { title: "Data exfiltration to 203.0.113.87", severity: "high", status: "resolved", assignee: "m.lindqvist", threatIdx: 12, assets: ["ws-hr-01", "cloud-gw-01"], openedDaysAgo: 12, description: "Low-and-slow HTTPS uploads from the HR VLAN to rotating one-time URLs. 340 MB over 6 days. Egress block applied, URLs sinkholed, no confirmed record-level loss." },
  { title: "Firmware integrity alert on iot-cam-01", severity: "medium", status: "new", assignee: null, threatIdx: -1, assets: ["iot-cam-01"], openedDaysAgo: 1, description: "Camera reported firmware hash mismatch after an unattended reboot. Vendor RMA pending; VLAN isolation applied as compensating control." },
  { title: "SSH brute force on bastion-01", severity: "medium", status: "resolved", assignee: "j.mereu", threatIdx: 15, assets: ["bastion-01"], openedDaysAgo: 68, description: "40 sources, 11k attempts, no successes (key-only auth). Ban list published to the edge firewall." },
  { title: "Privilege escalation attempt on k8s-ctl-01", severity: "critical", status: "triaged", assignee: "r.okafor", threatIdx: 4, assets: ["k8s-ctl-01", "srv-ci-01"], openedDaysAgo: 4, description: "Container escape attempt using a mounted host path, correlated with the IronVessel supply-chain probe. Node cordoned; workloads rescheduled; forensic image taken." },
  { title: "Phishing report: executive mailbox", severity: "high", status: "resolved", assignee: "j.mereu", threatIdx: 2, assets: ["ws-exec-01", "srv-mail-01"], openedDaysAgo: 16, description: "Weaponized invoice lure opened on ws-exec-01; winword.exe injected into a child process. Mailbox rule for external forwarding removed, credential reset, host re-imaged." },
  { title: "DNS tunneling detected on dns-02", severity: "high", status: "investigating", assignee: "m.lindqvist", threatIdx: 3, assets: ["dns-02", "ep-remote-02"], openedDaysAgo: 6, description: "High-entropy TXT query volume from ep-remote-02 to a registered lookalike domain. Query log exported; tunnel payload decoded as base32 chunks. Host offline pending analysis." },
];

// --- event catalogs ---

const eventCatalog: { category: string; severity: Severity; message: (src: string, dst: string) => string; weight: number }[] = [
  { category: "auth_failure", severity: "low", message: (s) => `Failed SSH login from ${s} (3 attempts)`, weight: 22 },
  { category: "auth_failure", severity: "medium", message: (s) => `Repeated auth failures from ${s} against account policy`, weight: 10 },
  { category: "malware_detected", severity: "high", message: (_s, d) => `EDR quarantine: trojan.generic on ${d}`, weight: 5 },
  { category: "malware_detected", severity: "critical", message: (_s, d) => `Ransomware behavior signature on ${d}: bulk file modification`, weight: 2 },
  { category: "dga_domain", severity: "medium", message: (_s, d) => `High-entropy domain queries from ${d} (sinkholed)`, weight: 6 },
  { category: "port_scan", severity: "low", message: (s) => `TCP SYN sweep from ${s} across 1,024 ports`, weight: 14 },
  { category: "beaconing", severity: "high", message: (s, d) => `Periodic beacon from ${d} to ${s} (jittered interval)`, weight: 5 },
  { category: "c2_contact", severity: "critical", message: (s, d) => `Confirmed C2 session ${d} -> ${s} (StepsWraith fingerprint)`, weight: 2 },
  { category: "exfil", severity: "high", message: (_s, d) => `Sustained outbound transfer from ${d} (340 MB / 6h)`, weight: 3 },
  { category: "priv_esc", severity: "high", message: (_s, d) => `UID 0 transition by service account on ${d}`, weight: 3 },
  { category: "lateral_movement", severity: "medium", message: (s, d) => `SMB admin share access ${s} -> ${d}`, weight: 6 },
  { category: "dns_anomaly", severity: "medium", message: (_s, d) => `TXT query volume anomaly from ${d}`, weight: 5 },
  { category: "patch_applied", severity: "info", message: (_s, d) => `Agent update applied on ${d} (4.2.1)`, weight: 8 },
  { category: "config_change", severity: "info", message: (_s, d) => `Firewall rule change committed on ${d}`, weight: 6 },
  { category: "login_success", severity: "info", message: (s, d) => `Interactive login ${s} -> ${d} (MFA ok)`, weight: 12 },
];

const externalSources = [
  "203.0.113.44", "198.51.100.23", "192.0.2.117", "203.0.113.87", "198.51.100.91",
  "45.83.x.0", "103.14.x.0", "185.220.x.0",
];

// --- main seed ---

export function seed(db: DatabaseSync): void {
  db.exec("BEGIN");
  try {
    seedUsers(db);
    const assetIds = seedAssets(db);
    seedLinks(db, assetIds);
    const actorIds = seedActors(db);
    const threatIds = seedThreats(db, actorIds);
    seedIndicators(db, threatIds);
    seedVulns(db, assetIds);
    seedIncidents(db, assetIds, threatIds);
    seedEvents(db, assetIds);
    seedMetrics(db);
    db.exec("COMMIT");
  } catch (err) {
    db.exec("ROLLBACK");
    throw err;
  }
}

function seedUsers(db: DatabaseSync): void {
  const users = [
    { username: "admin", displayName: "A. Reyes", role: "admin", password: "halosentry-admin" },
    { username: "analyst", displayName: "R. Okafor", role: "analyst", password: "halosentry-analyst" },
    { username: "viewer", displayName: "T. Shim", role: "viewer", password: "halosentry-viewer" },
  ];
  const stmt = db.prepare("INSERT INTO users (username, display_name, role, password_hash, salt) VALUES (?, ?, ?, ?, ?)");
  for (const u of users) {
    const salt = randomSalt();
    stmt.run(u.username, u.displayName, u.role, hashPassword(u.password, salt), salt);
  }
}

function randomSalt(): string {
  return Buffer.from(Array.from({ length: 16 }, () => int(0, 255))).toString("hex");
}

function seedAssets(db: DatabaseSync): Map<string, number> {
  const ids = new Map<string, number>();
  const stmt = db.prepare(
    `INSERT INTO assets (hostname, ip, kind, os, status, criticality, risk_score, agent_version, patch_level, internet_facing, exposed_services, last_seen)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  );
  for (const spec of assetSpecs) {
    const status = assetStatus(spec.kind);
    const risk = riskScore(spec.kind, spec.criticality, status);
    const lastSeen = spec.kind === "external" ? iso(NOW) : daysAgo(status === "offline" ? int(1, 4) : 0);
    const info = stmt.run(
      spec.hostname,
      spec.ip,
      spec.kind,
      spec.os,
      status,
      spec.criticality,
      risk,
      pick(agentVersions),
      pick(patchLevels),
      spec.internetFacing ? 1 : 0,
      JSON.stringify(spec.services ?? []),
      lastSeen,
    );
    ids.set(spec.hostname, Number(info.lastInsertRowid));
  }
  return ids;
}

function seedLinks(db: DatabaseSync, assetIds: Map<string, number>): void {
  const stmt = db.prepare(
    "INSERT INTO network_links (source, target, kind, bandwidth_mbps, utilization, suspicious) VALUES (?, ?, ?, ?, ?, ?)",
  );
  const link = (a: string, b: string, kind: "wired" | "wifi" | "vpn" | "internet", mbps: number, suspicious = false) => {
    const sa = assetIds.get(a);
    const sb = assetIds.get(b);
    if (!sa || !sb) throw new Error(`seed link missing asset ${a} or ${b}`);
    // A few links run hot to make network health interesting.
    const util = suspicious ? 0.86 + rnd() * 0.13 : rnd() < 0.07 ? 0.86 + rnd() * 0.13 : 0.05 + rnd() * 0.6;
    stmt.run(sa, sb, kind, mbps, Math.round(util * 1000) / 1000, suspicious ? 1 : 0);
  };

  link("external-internet", "fw-edge-01", "internet", 10000);
  link("external-internet", "rtr-isp-01", "internet", 10000);
  link("external-internet", "bastion-01", "internet", 1000);
  link("external-internet", "vpn-01", "internet", 1000);
  link("external-internet", "cloud-gw-01", "internet", 2000);
  link("c2-relay-7", "ws-eng-02", "internet", 100, true); // the story link

  link("fw-edge-01", "fw-core-01", "wired", 40000);
  link("fw-edge-01", "srv-web-01", "wired", 10000);
  link("fw-edge-01", "srv-web-02", "wired", 10000);
  link("fw-edge-01", "srv-mail-01", "wired", 10000);
  link("fw-edge-01", "vpn-01", "wired", 10000);
  link("fw-edge-01", "bastion-01", "wired", 10000);

  link("fw-core-01", "sw-core-01", "wired", 40000);
  link("fw-core-01", "sw-core-02", "wired", 40000);
  link("sw-core-01", "sw-core-02", "wired", 40000);

  link("sw-core-01", "sw-acc-01", "wired", 10000);
  link("sw-core-01", "sw-acc-02", "wired", 10000);
  link("sw-core-02", "sw-acc-03", "wired", 10000);
  link("sw-core-02", "sw-acc-04", "wired", 10000);

  for (const s of ["srv-app-01", "srv-app-02", "srv-app-03", "srv-ci-01", "srv-backup-01", "srv-file-01", "k8s-ctl-01", "k8s-ctl-02", "db-primary-01", "db-replica-01", "db-analytics-01", "dns-01", "dns-02", "cloud-gw-01"]) {
    link(chance(0.5) ? "sw-core-01" : "sw-core-02", s, "wired", 10000);
  }

  link("db-primary-01", "db-replica-01", "wired", 10000);
  link("db-primary-01", "srv-app-01", "wired", 10000);
  link("db-primary-01", "srv-app-02", "wired", 10000);
  link("db-primary-01", "srv-app-03", "wired", 10000);
  link("db-primary-01", "db-analytics-01", "wired", 10000);

  link("vpn-01", "bastion-01", "vpn", 1000);
  link("vpn-01", "ws-exec-01", "vpn", 100);
  link("vpn-01", "ep-remote-01", "vpn", 100);
  link("vpn-01", "ep-remote-02", "vpn", 100);

  for (const w of ["ws-fin-01", "ws-fin-02", "ws-fin-03"]) link("sw-acc-01", w, "wired", 1000);
  for (const w of ["ws-eng-01", "ws-eng-02", "ws-eng-03", "ws-eng-04"]) link("sw-acc-02", w, "wired", 1000);
  link("sw-acc-03", "ws-hr-01", "wired", 1000);
  link("sw-acc-03", "ws-exec-01", "wired", 1000);
  link("sw-acc-03", "ws-exec-02", "wired", 1000);
  for (const i of ["iot-cam-01", "iot-cam-02", "iot-print-01", "iot-badge-01"]) link("sw-acc-04", i, "wired", 1000);
  for (const e of ["ep-sales-01", "ep-sales-02", "ep-sales-03", "ep-sales-04"]) link("sw-acc-04", e, "wifi", 300);
  link("sw-acc-04", "ep-remote-01", "wifi", 300);
  link("sw-acc-04", "ep-remote-02", "wifi", 300);

  // Internal DNS resolution paths for the workstations involved in incidents.
  link("ws-eng-02", "dns-01", "wired", 1000);
  link("ws-hr-01", "dns-02", "wired", 1000);
  link("ep-remote-02", "dns-02", "wifi", 300);
}

function seedActors(db: DatabaseSync): number[] {
  const ids: number[] = [];
  const stmt = db.prepare(
    "INSERT INTO threat_actors (name, alias, origin, sophistication, active, first_seen, description) VALUES (?, ?, ?, ?, ?, ?, ?)",
  );
  for (const a of actors) {
    const info = stmt.run(a.name, a.alias, a.origin, a.sophistication, a.active, daysAgo(a.firstSeenDays), a.description);
    ids.push(Number(info.lastInsertRowid));
  }
  return ids;
}

function activitySeries(base: number, trend: number): number[] {
  // 30 daily values with weekly rhythm and a trend component.
  const out: number[] = [];
  for (let d = 29; d >= 0; d--) {
    const weekly = [0.6, 1.1, 1.2, 1.15, 1.05, 0.7, 0.55][ (29 - d) % 7 ];
    const drift = 1 + trend * ((29 - d) / 29);
    const noise = 0.5 + rnd();
    out.push(Math.max(0, Math.round(base * weekly * drift * noise)));
  }
  return out;
}

function seedThreats(db: DatabaseSync, actorIds: number[]): number[] {
  const ids: number[] = [];
  const stmt = db.prepare(
    `INSERT INTO threats (name, actor_id, severity, status, campaign, mitre_techniques, first_seen, last_seen, description, activity)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  );
  threatSpecs.forEach((spec, i) => {
    const trend = spec.status === "active" ? (spec.severity === "critical" ? 0.9 : 0.3) : -0.5;
    const base = spec.severity === "critical" ? 14 : spec.severity === "high" ? 8 : spec.severity === "medium" ? 4 : 2;
    const info = stmt.run(
      spec.name,
      spec.actor >= 0 ? actorIds[spec.actor] : null,
      spec.severity,
      spec.status,
      spec.campaign,
      JSON.stringify(spec.techniques),
      daysAgo(spec.firstDays),
      daysAgo(spec.lastDays),
      spec.description,
      JSON.stringify(activitySeries(base, trend)),
    );
    ids.push(Number(info.lastInsertRowid));
    void i;
  });
  return ids;
}

function seedIndicators(db: DatabaseSync, threatIds: number[]): void {
  const stmt = db.prepare("INSERT INTO indicators (threat_id, type, value, confidence, first_seen) VALUES (?, ?, ?, ?, ?)");
  const hex = () => Array.from({ length: 64 }, () => "0123456789abcdef"[int(0, 15)]).join("");
  const domains = [
    "sync-updatesvc.com", "cdn-static-mirage.net", "invoice-portal-secure.cc", "dl-patchhub.org",
    "api-telemetry-mirage.io", "news-digest-daily.info", "auth-token-refresh.net", "edge-node-mirage.dev",
  ];
  threatIds.forEach((threatId, i) => {
    const n = int(2, 5);
    for (let k = 0; k < n; k++) {
      const roll = rnd();
      let type: "ipv4" | "domain" | "sha256" | "url" | "email";
      let value: string;
      if (roll < 0.3) {
        type = "ipv4";
        value = `${pick(["203.0.113", "198.51.100", "192.0.2"])}.${int(1, 250)}`;
      } else if (roll < 0.55) {
        type = "domain";
        value = domains[(i + k) % domains.length];
      } else if (roll < 0.75) {
        type = "sha256";
        value = hex();
      } else if (roll < 0.9) {
        type = "url";
        value = `hxxps://203.0.113.${int(1, 250)}/gate/${hex().slice(0, 12)}.php`;
      } else {
        type = "email";
        value = `billing@${domains[(i + k) % domains.length]}`;
      }
      stmt.run(threatId, type, value, int(55, 98), daysAgo(int(1, 60)));
    }
  });
}

function seedVulns(db: DatabaseSync, assetIds: Map<string, number>): number[] {
  const ids: number[] = [];
  const vulnStmt = db.prepare(
    `INSERT INTO vulnerabilities (cve, product, cvss, severity, exploit, patch_available, status, published, description, remediation, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  );
  const linkStmt = db.prepare("INSERT INTO asset_vulnerabilities (vulnerability_id, asset_id) VALUES (?, ?)");
  const softwareKinds: AssetKind[] = ["server", "database", "cloud", "workstation", "endpoint"];
  const softwareAssets = [...assetIds.entries()].filter(([hostname]) => {
    const spec = assetSpecs.find((s) => s.hostname === hostname);
    return spec ? softwareKinds.includes(spec.kind) : false;
  });

  vulnSpecs.forEach((spec, i) => {
    const severity = severityForCvss(spec.cvss);
    const published = daysAgo(spec.daysAgo);
    const info = vulnStmt.run(
      `CVE-2026-${String(31000 + i * 137 + int(0, 99)).slice(0, 5)}`,
      spec.product,
      spec.cvss,
      severity,
      spec.exploit,
      spec.patchAvailable ? 1 : 0,
      spec.status,
      published,
      spec.description,
      spec.remediation,
      iso(NOW - Math.floor(spec.daysAgo / 2) * DAY),
    );
    const vulnId = Number(info.lastInsertRowid);
    ids.push(vulnId);
    // 1-6 affected assets; critical/high are more widely affected.
    const count = severity === "critical" ? int(3, 6) : severity === "high" ? int(2, 5) : int(1, 3);
    const chosen = new Set<number>();
    for (let k = 0; k < count && softwareAssets.length; k++) {
      const [, id] = pick(softwareAssets);
      if (!chosen.has(id)) {
        chosen.add(id);
        linkStmt.run(vulnId, id);
      }
    }
  });
  return ids;
}

function seedIncidents(db: DatabaseSync, assetIds: Map<string, number>, threatIds: number[]): void {
  const incStmt = db.prepare(
    `INSERT INTO incidents (title, severity, status, assignee, threat_id, mitre_techniques, opened_at, updated_at, description)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  );
  const assetStmt = db.prepare("INSERT INTO incident_assets (incident_id, asset_id) VALUES (?, ?)");
  const tlStmt = db.prepare(
    "INSERT INTO incident_timeline (incident_id, kind, actor, summary, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)",
  );
  const evStmt = db.prepare(
    "INSERT INTO incident_evidence (incident_id, kind, label, artifact, size_bytes, collected_at) VALUES (?, ?, ?, ?, ?, ?)",
  );
  const acStmt = db.prepare(
    "INSERT INTO incident_actions (incident_id, description, done, created_by, created_at) VALUES (?, ?, ?, ?, ?)",
  );

  const analysts = ["r.okafor", "m.lindqvist", "j.mereu"];

  incidentSpecs.forEach((spec, i) => {
    const opened = NOW - spec.openedDaysAgo * DAY;
    const updated = Math.min(NOW, opened + int(2, Math.max(3, spec.openedDaysAgo)) * HOUR);
    const threatId = spec.threatIdx >= 0 ? threatIds[spec.threatIdx] : null;
    const techniques = spec.threatIdx >= 0 ? threatSpecs[spec.threatIdx].techniques : [T.t1078];
    const info = incStmt.run(
      spec.title,
      spec.severity,
      spec.status,
      spec.assignee,
      threatId,
      JSON.stringify(techniques),
      iso(opened),
      iso(updated),
      spec.description,
    );
    const incidentId = Number(info.lastInsertRowid);

    for (const hostname of spec.assets) {
      const assetId = assetIds.get(hostname);
      if (assetId) assetStmt.run(incidentId, assetId);
    }

    // Timeline: opened, triage, notes, status moves.
    tlStmt.run(incidentId, "system", "system", "Incident opened by detection pipeline", spec.severity + " severity, auto-correlated with threat intel", iso(opened));
    const order: IncidentSpec["status"][] = ["new", "triaged", "investigating", "contained", "resolved"];
    const reached = order.indexOf(spec.status);
    for (let s = 1; s <= reached; s++) {
      tlStmt.run(incidentId, "status", analysts[(i + s) % 3], `Status changed: ${order[s - 1]} -> ${order[s]}`, null, iso(opened + s * 3 * HOUR));
    }
    const noteCount = spec.status === "new" ? 1 : int(2, 4);
    const notes = [
      "Pulled EDR process tree; parent is a scheduled task created 40 minutes before first beacon.",
      "Netflow confirms the transfer pattern; no equivalent traffic in the prior 14 days.",
      "Hash matched an Intel feed entry published yesterday. Confidence raised to 92.",
      "Isolation applied. Memory capture queued before reboot.",
      "User confirms they opened the attachment; mailbox rule for forwarding removed.",
      "Cross-referenced with vulnerability scan: affected host runs the vulnerable build.",
    ];
    for (let n = 0; n < noteCount; n++) {
      tlStmt.run(incidentId, "note", analysts[(i + n) % 3], notes[(i + n) % notes.length], null, iso(opened + (n + 1) * 5 * HOUR));
    }

    // Evidence.
    const evidence = [
      { kind: "pcap", label: "beacon_window_14h.pcap", size: int(2, 90) * 1024 * 1024 },
      { kind: "log", label: "edr_process_tree.json", size: int(40, 900) * 1024 },
      { kind: "hash", label: "implant_sha256.txt", size: 96 },
      { kind: "memory", label: "ws_mem_raw.lime", size: int(4, 16) * 1024 * 1024 * 1024 },
      { kind: "config", label: "firewall_rules_before.diff", size: int(2, 20) * 1024 },
    ];
    const evCount = int(2, 4);
    for (let e = 0; e < evCount; e++) {
      const ev = evidence[(i + e) % evidence.length];
      evStmt.run(incidentId, ev.kind, ev.label, `s3://halosentry-evidence/inc-${2400 + i}/${ev.label}`, ev.size, iso(opened + e * 2 * HOUR));
      tlStmt.run(incidentId, "evidence", "system", `Evidence collected: ${ev.label}`, ev.kind, iso(opened + e * 2 * HOUR));
    }

    // Actions.
    const actions = [
      { description: "Isolate affected host from the network", done: true },
      { description: "Capture memory and disk image", done: spec.status !== "new" },
      { description: "Rotate credentials for affected accounts", done: ["resolved", "contained"].includes(spec.status) },
      { description: "Block IOCs at edge firewall", done: spec.threatIdx >= 0 },
      { description: "Rebuild host from known-good image", done: spec.status === "resolved" },
      { description: "Write detection rule and promote to blocking", done: false },
    ];
    const actCount = int(3, 5);
    for (let a = 0; a < actCount; a++) {
      const act = actions[(i + a) % actions.length];
      acStmt.run(incidentId, act.description, act.done ? 1 : 0, analysts[i % 3], iso(opened + (a + 1) * 4 * HOUR));
    }
  });
}

function seedEvents(db: DatabaseSync, assetIds: Map<string, number>): void {
  const stmt = db.prepare(
    "INSERT INTO security_events (ts, category, severity, source_ip, dest_asset_id, message, count) VALUES (?, ?, ?, ?, ?, ?, ?)",
  );
  const internalHosts = [...assetIds.keys()].filter((h) => !h.startsWith("external") && !h.startsWith("c2-"));
  const totalWeight = eventCatalog.reduce((s, e) => s + e.weight, 0);

  for (let i = 0; i < 1500; i++) {
    // Weighted pick from the catalog.
    let roll = rnd() * totalWeight;
    let entry = eventCatalog[0];
    for (const e of eventCatalog) {
      roll -= e.weight;
      if (roll <= 0) {
        entry = e;
        break;
      }
    }
    // Denser toward "now": bias timestamps into the last 48 hours.
    const ageMs = chance(0.55) ? rnd() * 2 * DAY : rnd() * 7 * DAY;
    const ts = iso(NOW - ageMs);
    const src = entry.category === "beaconing" || entry.category === "c2_contact" || entry.category === "exfil"
      ? "198.51.100.23"
      : pick(externalSources);
    const dest = entry.category === "port_scan" || entry.category === "auth_failure"
      ? pick(internalHosts.slice(0, 12))
      : pick(internalHosts);
    stmt.run(ts, entry.category, entry.severity, src, assetIds.get(dest) ?? null, entry.message(src, dest), int(1, entry.severity === "low" ? 40 : 3));
  }
}

function seedMetrics(db: DatabaseSync): void {
  const stmt = db.prepare(
    `INSERT INTO daily_metrics (date, incidents_open, incidents_new, incidents_resolved, events_total, events_blocked, mean_risk, posture, threats_active, vulns_critical_open, endpoints_online)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  );
  // 90 days ending today. Posture tracks the live composite score (~50).
  let posture = 58;
  let meanRisk = 44;
  let criticalOpen = 9;
  for (let d = 89; d >= 0; d--) {
    const date = iso(NOW - d * DAY).slice(0, 10);
    const weekend = [0, 6].includes(new Date(date + "T00:00:00Z").getUTCDay());
    posture = clamp(posture + (rnd() - 0.54) * 2.0, 42, 66);
    meanRisk = clamp(meanRisk + (rnd() - 0.55) * 1.8, 26, 52);
    if (chance(0.18)) criticalOpen = clamp(criticalOpen + int(-1, 1), 3, 12);
    const incidentsNew = weekend ? int(0, 1) : int(0, 3);
    const incidentsResolved = chance(0.7) ? int(0, 2) : 0;
    const eventsTotal = (weekend ? int(120, 220) : int(180, 420));
    stmt.run(
      date,
      clamp(Math.round(posture / 12), 2, 9),
      incidentsNew,
      incidentsResolved,
      eventsTotal,
      Math.round(eventsTotal * (0.55 + rnd() * 0.3)),
      Math.round(meanRisk * 10) / 10,
      Math.round(posture * 10) / 10,
      int(3, 7),
      criticalOpen,
      int(41, 46),
    );
  }
}

function clamp(v: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, v));
}