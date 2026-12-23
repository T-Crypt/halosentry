-- HaloSentry schema. Applied automatically on first run (see server/db.ts).

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin','analyst','viewer')),
  password_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS assets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  hostname TEXT NOT NULL UNIQUE,
  ip TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('firewall','router','switch','dns','vpn','bastion','server','database','cloud','workstation','endpoint','iot','external')),
  os TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('online','offline','degraded')),
  criticality INTEGER NOT NULL CHECK (criticality BETWEEN 1 AND 5),
  risk_score REAL NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
  agent_version TEXT NOT NULL,
  patch_level TEXT NOT NULL,
  internet_facing INTEGER NOT NULL DEFAULT 0,
  exposed_services TEXT NOT NULL DEFAULT '[]', -- JSON array of {port,proto,service}
  last_seen TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'seed', -- 'seed' for synthetic data, 'scan' for imported scans
  quarantined INTEGER NOT NULL DEFAULT 0 -- set when a counterfactual scenario is committed
);

CREATE TABLE IF NOT EXISTS network_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  target INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('wired','wifi','vpn','internet')),
  bandwidth_mbps REAL NOT NULL,
  utilization REAL NOT NULL CHECK (utilization BETWEEN 0 AND 1),
  suspicious INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_links_source ON network_links(source);
CREATE INDEX IF NOT EXISTS idx_links_target ON network_links(target);

CREATE TABLE IF NOT EXISTS threat_actors (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  alias TEXT NOT NULL,
  origin TEXT NOT NULL,
  sophistication INTEGER NOT NULL CHECK (sophistication BETWEEN 1 AND 5),
  active INTEGER NOT NULL,
  first_seen TEXT NOT NULL,
  description TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS threats (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  actor_id INTEGER REFERENCES threat_actors(id),
  severity TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low')),
  status TEXT NOT NULL CHECK (status IN ('active','contained','resolved','historical')),
  campaign TEXT NOT NULL,
  mitre_techniques TEXT NOT NULL, -- JSON array of MitreTechnique
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  description TEXT NOT NULL,
  activity TEXT NOT NULL -- JSON array of 30 daily counts
);

CREATE TABLE IF NOT EXISTS indicators (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  threat_id INTEGER REFERENCES threats(id) ON DELETE CASCADE,
  type TEXT NOT NULL CHECK (type IN ('ipv4','domain','sha256','url','email')),
  value TEXT NOT NULL,
  confidence INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
  first_seen TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_indicators_threat ON indicators(threat_id);

CREATE TABLE IF NOT EXISTS vulnerabilities (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cve TEXT NOT NULL UNIQUE,
  product TEXT NOT NULL,
  cvss REAL NOT NULL CHECK (cvss BETWEEN 0 AND 10),
  severity TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low')),
  exploit TEXT NOT NULL CHECK (exploit IN ('none','poc','weaponized')),
  patch_available INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('open','in_progress','patched','accepted')),
  published TEXT NOT NULL,
  description TEXT NOT NULL,
  remediation TEXT NOT NULL,
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE TABLE IF NOT EXISTS asset_vulnerabilities (
  vulnerability_id INTEGER NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
  asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  PRIMARY KEY (vulnerability_id, asset_id)
);

CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low')),
  status TEXT NOT NULL CHECK (status IN ('new','triaged','investigating','contained','resolved')),
  assignee TEXT,
  threat_id INTEGER REFERENCES threats(id),
  mitre_techniques TEXT NOT NULL DEFAULT '[]', -- JSON array of MitreTechnique
  opened_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  description TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incident_assets (
  incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  PRIMARY KEY (incident_id, asset_id)
);

CREATE TABLE IF NOT EXISTS incident_timeline (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('status','note','action','evidence','system')),
  actor TEXT NOT NULL,
  summary TEXT NOT NULL,
  detail TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_timeline_incident ON incident_timeline(incident_id);

CREATE TABLE IF NOT EXISTS incident_evidence (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('log','pcap','hash','memory','config')),
  label TEXT NOT NULL,
  artifact TEXT NOT NULL,
  size_bytes INTEGER,
  collected_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incident_actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  description TEXT NOT NULL,
  done INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL
);

-- Counterfactual sandbox scenarios. Interventions are JSON:
-- {"quarantine": [assetId], "sever": [linkId], "patch": [vulnId]}.
-- Nothing here touches live rows until committed_at is set.
CREATE TABLE IF NOT EXISTS sandbox_scenarios (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  interventions TEXT NOT NULL,
  committed_at TEXT,
  committed_incident_id INTEGER REFERENCES incidents(id),
  -- active | committed | reverted; revert_json holds the exact pre-commit
  -- row states (severed links, quarantined assets, patched CVEs) so a commit
  -- can be undone without guessing.
  status TEXT NOT NULL DEFAULT 'active',
  revert_json TEXT
);

CREATE TABLE IF NOT EXISTS security_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  category TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
  source_ip TEXT NOT NULL,
  dest_asset_id INTEGER REFERENCES assets(id),
  message TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON security_events(ts);
CREATE INDEX IF NOT EXISTS idx_events_dest ON security_events(dest_asset_id);

CREATE TABLE IF NOT EXISTS daily_metrics (
  date TEXT PRIMARY KEY,
  incidents_open INTEGER NOT NULL,
  incidents_new INTEGER NOT NULL,
  incidents_resolved INTEGER NOT NULL,
  events_total INTEGER NOT NULL,
  events_blocked INTEGER NOT NULL,
  mean_risk REAL NOT NULL,
  posture REAL NOT NULL,
  threats_active INTEGER NOT NULL,
  vulns_critical_open INTEGER NOT NULL,
  endpoints_online INTEGER NOT NULL
);

-- Cross-entity audit trail. Incident-scoped history lives in incident_timeline;
-- this table records security-relevant state changes across all entity types.
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  entity_type TEXT NOT NULL,
  entity_id INTEGER,
  detail TEXT,
  before_value TEXT,
  after_value TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);

-- One row per scan import attempt, successful or not. Counts are populated on
-- success; a failed parse leaves status 'error' with the message in summary.
CREATE TABLE IF NOT EXISTS ingest_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  started_at TEXT NOT NULL,
  finished_at TEXT NOT NULL,
  format TEXT NOT NULL CHECK (format IN ('nmap-xml','json')),
  source TEXT NOT NULL,
  actor TEXT NOT NULL,
  hosts_total INTEGER NOT NULL,
  hosts_new INTEGER NOT NULL,
  hosts_updated INTEGER NOT NULL,
  services_seen INTEGER NOT NULL,
  cves_seen INTEGER NOT NULL,
  cves_new INTEGER NOT NULL,
  links_new INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ok','error')),
  summary TEXT NOT NULL
);