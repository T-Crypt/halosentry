// Shared API types used by both the server (response shaping) and the client.

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Role = "admin" | "analyst" | "viewer";

export type AssetKind =
  | "firewall"
  | "router"
  | "switch"
  | "dns"
  | "vpn"
  | "bastion"
  | "server"
  | "database"
  | "cloud"
  | "workstation"
  | "endpoint"
  | "iot"
  | "external";

export type AssetStatus = "online" | "offline" | "degraded";

export interface Asset {
  id: number;
  hostname: string;
  ip: string;
  kind: AssetKind;
  os: string;
  status: AssetStatus;
  criticality: number; // 1-5
  risk_score: number; // 0-100
  agent_version: string;
  patch_level: string;
  internet_facing: boolean;
  last_seen: string; // ISO
  /** Isolated on its links after a committed counterfactual scenario. */
  quarantined: boolean;
}

export interface TopologyNode extends Asset {
  threat: ThreatIndicator;
  open_vulns: number;
  open_critical_vulns: number;
}

export interface ThreatIndicator {
  level: "critical" | "elevated" | "watch" | "none";
  label: string | null;
}

export interface TopologyLink {
  id: number;
  source: number;
  target: number;
  kind: "wired" | "wifi" | "vpn" | "internet";
  bandwidth_mbps: number;
  utilization: number; // 0-1
  suspicious: boolean;
}

export interface TopologyPayload {
  nodes: TopologyNode[];
  links: TopologyLink[];
  generated_at: string;
}

export interface NodeConnection {
  link_id: number;
  kind: TopologyLink["kind"];
  utilization: number;
  suspicious: boolean;
  peer: { id: number; hostname: string; kind: AssetKind; status: AssetStatus };
}

export interface NodeDetail {
  node: TopologyNode;
  connections: NodeConnection[];
  vulns: Vulnerability[];
  events: SecurityEvent[];
  incidents: IncidentSummary[];
}

export interface SurfaceService {
  hostname: string;
  ip: string;
  port: number;
  proto: "tcp" | "udp";
  service: string;
}

export interface SurfacePayload {
  internet_facing_count: number;
  exposed_service_count: number;
  services: SurfaceService[];
  external_links: number;
  vpn_endpoints: number;
}

// --- dashboard ---

export interface PostureFactor {
  label: string;
  points: number; // negative
}

export interface DashboardSummary {
  posture: {
    score: number; // 0-100
    delta_7d: number;
    grade: string;
    factors: PostureFactor[];
    trend_30d: number[];
  };
  kpis: {
    active_threats: number;
    active_threats_delta: number;
    active_threats_series: number[];
    critical_vulns: number;
    critical_vulns_delta: number;
    critical_vulns_series: number[];
    endpoints_online: number;
    endpoints_total: number;
    endpoints_series: number[];
    open_incidents: number;
    open_incidents_delta: number;
    open_incidents_series: number[];
  };
  network_health: {
    score: number;
    status: string;
    avg_utilization: number;
    saturated_links: number;
    suspicious_links: number;
    degraded_assets: number;
  };
  risk_distribution: { band: string; count: number }[];
  timeline: TimelineBucket[];
  trends: DailyMetric[];
  recent_events: SecurityEvent[];
  top_threats: ThreatSummary[];
}

export interface TimelineBucket {
  hour: string; // ISO
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface DailyMetric {
  date: string;
  incidents_new: number;
  incidents_resolved: number;
  incidents_open: number;
  events_total: number;
  events_blocked: number;
  mean_risk: number;
  posture: number;
  threats_active: number;
  vulns_critical_open: number;
  endpoints_online: number;
}

// --- security events ---

export interface SecurityEvent {
  id: number;
  ts: string;
  category: string;
  severity: Severity;
  source_ip: string;
  dest_hostname: string | null;
  message: string;
  count: number;
}

// --- threat intelligence ---

export interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
}

export interface ThreatActor {
  id: number;
  name: string;
  alias: string;
  origin: string;
  sophistication: number; // 1-5
  active: boolean;
  first_seen: string;
  description: string;
}

export interface ThreatSummary {
  id: number;
  name: string;
  severity: Severity;
  status: "active" | "contained" | "resolved" | "historical";
  campaign: string;
  actor: { id: number; name: string; alias: string; sophistication: number } | null;
  technique_count: number;
  first_seen: string;
  last_seen: string;
  ioc_count: number;
}

export interface ThreatDetail extends ThreatSummary {
  description: string;
  mitre_techniques: MitreTechnique[];
  indicators: Indicator[];
  activity: number[]; // 30 daily values
  related_incidents: IncidentSummary[];
}

export interface Indicator {
  id: number;
  type: "ipv4" | "domain" | "sha256" | "url" | "email";
  value: string;
  confidence: number; // 0-100
  first_seen: string;
}

export interface ActorDetail extends ThreatActor {
  threat_count: number;
  active_threat_count: number;
  indicator_count: number;
  threats: ThreatSummary[];
}

// --- vulnerabilities ---

export type VulnStatus = "open" | "in_progress" | "patched" | "accepted";

export interface Vulnerability {
  id: number;
  cve: string;
  product: string;
  cvss: number;
  severity: Severity;
  exploit: "none" | "poc" | "weaponized";
  patch_available: boolean;
  status: VulnStatus;
  published: string;
  description: string;
  remediation: string;
  affected_count?: number;
}

export interface VulnSummary {
  total: number;
  open: number;
  in_progress: number;
  patched: number;
  accepted: number;
  open_by_severity: Record<string, number>;
  mean_cvss_open: number;
  weaponized_open: number;
}

export interface VulnDetail extends Vulnerability {
  affected_assets: Asset[];
}

// --- incidents ---

export type IncidentStatus = "new" | "triaged" | "investigating" | "contained" | "resolved";

export interface IncidentSummary {
  id: number;
  title: string;
  severity: Severity;
  status: IncidentStatus;
  assignee: string | null;
  opened_at: string;
  updated_at: string;
  threat_name: string | null;
  asset_count: number;
}

export interface TimelineEntry {
  id: number;
  kind: "status" | "note" | "action" | "evidence" | "system";
  actor: string;
  summary: string;
  detail: string | null;
  created_at: string;
}

export interface Evidence {
  id: number;
  kind: "log" | "pcap" | "hash" | "memory" | "config";
  label: string;
  artifact: string;
  size_bytes: number | null;
  collected_at: string;
}

export interface IncidentAction {
  id: number;
  description: string;
  done: boolean;
  created_by: string;
  created_at: string;
}

export interface IncidentDetail extends IncidentSummary {
  description: string;
  mitre_techniques: MitreTechnique[];
  assets: Asset[];
  timeline: TimelineEntry[];
  evidence: Evidence[];
  actions: IncidentAction[];
}

// --- contagion forecast ---

export interface ForecastStep {
  hour: number;
  /** Sum of per-node compromise probabilities: expected compromised assets. */
  expected_compromised: number;
  /** Assets at or above 50% likelihood. */
  likely_compromised: number;
  /** Probability-weighted criticality of infrastructure nodes. */
  critical_infra: number;
  /** Incidents open now plus projected new ones from the blast radius. */
  projected_incidents: number;
  /** Posture score if the projected state were live today. */
  posture: number;
}

export interface ForecastNodeSeries {
  id: number;
  hostname: string;
  ip: string;
  kind: AssetKind;
  p0: number;
  pmax: number;
  /** Compromise probability per hour, index = hour. */
  series: number[];
}

export interface ForecastTtpSummary {
  active_campaigns: number;
  external: number;
  lateral: number;
  impact: number;
  pressure: number;
}

export interface ForecastResult {
  generated_at: string;
  horizon_hours: number;
  asset_count: number;
  /** Live posture score and expected compromised mass at t=0, before projection. */
  baseline: { posture: number; expected_compromised: number };
  ttps: ForecastTtpSummary;
  steps: ForecastStep[];
  nodes: ForecastNodeSeries[];
}

// --- scan ingestion ---

export interface IngestRun {
  id: number;
  started_at: string;
  finished_at: string;
  format: "nmap-xml" | "json";
  source: string;
  actor: string;
  hosts_total: number;
  hosts_new: number;
  hosts_updated: number;
  services_seen: number;
  cves_seen: number;
  cves_new: number;
  links_new: number;
  status: "ok" | "error";
  summary: string;
}

export interface IngestRunsResponse {
  items: IngestRun[];
}

export interface IngestResult {
  run: IngestRun;
  new_assets: { id: number; hostname: string; ip: string; kind: AssetKind }[];
  new_cves: string[];
  posture_after: number;
}

// --- auth ---

export interface SessionUser {
  id: number;
  username: string;
  display_name: string;
  role: Role;
}

export interface AuthResponse {
  user: SessionUser;
}
// --- counterfactual sandbox ---

export interface SandboxInterventions {
  /** Asset ids to isolate on their links. */
  quarantine: number[];
  /** network_links row ids to sever. */
  sever: number[];
  /** vulnerabilities row ids to patch (close). */
  patch: number[];
}

export interface SandboxScenario {
  id: number;
  name: string;
  created_by: string;
  created_at: string;
  interventions: SandboxInterventions;
  committed_at: string | null;
  committed_incident_id: number | null;
  /** active until commit; reverted once a commit is undone. */
  status: "active" | "committed" | "reverted";
}

export interface SandboxRunResult {
  horizon_hours: number;
  /** Live posture and expected compromised mass before any projection. */
  baseline: ForecastResult["baseline"];
  baseline_steps: ForecastStep[];
  scenario_steps: ForecastStep[];
  delta: {
    /** Scenario minus baseline at the final hour; negative is better. */
    expected_at_end: number;
    posture_at_end: number;
    likely_at_end: number;
    /** Largest single-hour blast-radius gap over the horizon. */
    max_blast_gap: number;
  };
}

export interface RecommendationItem {
  rank: number;
  kind: "quarantine" | "sever" | "patch";
  target_id: number;
  label: string;
  cost: number;
  /** Drop in expected compromised assets at the horizon for this pick. */
  delta_expected: number;
  /** Posture improvement at the horizon for this pick; positive is better. */
  delta_posture: number;
  /**
   * Average assets kept uncompromised across the horizon (area between the
   * baseline and scenario curves divided by hours). Nonzero even when the
   * horizon endpoint saturates either way, so delay-only wins still rank.
   */
  delay_assets_avg: number;
}

export interface RecommendationResult {
  budget: number;
  k: number;
  hours: number;
  items: RecommendationItem[];
}
