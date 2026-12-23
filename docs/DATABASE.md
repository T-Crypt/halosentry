# Halosentry database schema

SQLite file at `server/data/halosentry.db` (WAL mode, foreign keys ON). Created and seeded on first
boot from `server/schema.sql`; delete the file to reseed. The seed is deterministic (fixed PRNG
seed), so every install gets the same dataset with timestamps relative to "now".

## Tables

### Identity

- **users** — `id`, `username` (unique), `display_name`, `role` (`admin|analyst|viewer`),
  `password_hash` (scrypt, hex), `salt`, `created_at`.
- **sessions** — `token_hash` (SHA-256 of the cookie token, primary key), `user_id` FK,
  `expires_at`, `created_at`. Index on `user_id`.

### Inventory

- **assets** — one row per monitored host. `hostname` unique, `ip`, `kind` (13 classes including
  `external`), `os`, `status` (`online|offline|degraded`), `criticality` 1-5, `risk_score` 0-100,
  `agent_version`, `patch_level`, `internet_facing`, `exposed_services` (JSON array of
  `{port,proto,service}`), `last_seen`.
- **network_links** — directed edges: `source`, `target` FK to assets, `kind`
  (`wired|wifi|vpn|internet`), `bandwidth_mbps`, `utilization` 0-1, `suspicious` boolean.
  Indexed on both endpoints.

### Threat intelligence

- **threat_actors** — fictional groups: `name` unique, `alias`, `origin`, `sophistication` 1-5,
  `active`, `first_seen`, `description`.
- **threats** — campaigns/incident sets: `name`, `actor_id` FK (nullable), `severity`, `status`
  (`active|contained|resolved|historical`), `campaign`, `mitre_techniques` (JSON array of
  `{id,name,tactic}`), `first_seen`, `last_seen`, `description`, `activity` (JSON, 30 daily
  counts).
- **indicators** — IOCs: `threat_id` FK cascade, `type`
  (`ipv4|domain|sha256|url|email`), `value`, `confidence` 0-100, `first_seen`.

### Vulnerabilities

- **vulnerabilities** — `cve` unique, `product`, `cvss` 0-10, `severity`, `exploit`
  (`none|poc|weaponized`), `patch_available`, `status`
  (`open|in_progress|patched|accepted`), `published`, `description`, `remediation`, `updated_at`.
- **asset_vulnerabilities** — join table, composite primary key, cascades on both sides.

### Incidents

- **incidents** — `title`, `severity`, `status`
  (`new|triaged|investigating|contained|resolved`), `assignee`, `threat_id` FK nullable,
  `mitre_techniques` JSON, `opened_at`, `updated_at`, `description`.
- **incident_assets** — join table (cascade both sides).
- **incident_timeline** — the audit trail: `incident_id` FK cascade, `kind`
  (`status|note|action|evidence|system`), `actor`, `summary`, `detail`, `created_at`. Indexed.
- **incident_evidence** — `kind` (`log|pcap|hash|memory|config`), `label`, `artifact` (store
  path), `size_bytes`, `collected_at`.
- **incident_actions** — remediation checklist: `description`, `done`, `created_by`,
  `created_at`.

### Telemetry

- **security_events** — `ts`, `category`, `severity`, `source_ip`, `dest_asset_id` FK nullable,
  `message`, `count`. Indexed on `ts` and `dest_asset_id`.
- **daily_metrics** — one row per day for 90 days: incident open/new/resolved counts, event
  totals and blocked, mean risk, posture, active threats, open critical vulns, endpoints online.
  Feeds trend charts and KPI deltas.
- **audit_log** — cross-entity audit trail: `ts`, `actor`, `action` (`login`, `login_failed`,
  `logout`, `user_create`, `vuln_status`, `incident_status`), `entity_type`, `entity_id`,
  `detail`, `before_value`, `after_value`. Indexed on `ts`. Incident-scoped history stays in
  `incident_timeline`; this table answers "who changed what, anywhere".

## Access control

The API is the only consumer. Every statement is prepared with bound parameters; no user input
is concatenated into SQL. Role checks happen in middleware before handlers run.