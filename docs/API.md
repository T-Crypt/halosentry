# HaloSentry API

Base path: `/api`. All responses are JSON. Authenticated endpoints require the `halosentry_session`
cookie returned by login.

Conventions:

- Errors: `{ "error": { "code": string, "message": string } }` with a matching HTTP status.
  `400` validation, `401` unauthenticated, `403` role, `404` missing, `409` conflict, `429`
  rate limited, `500` unexpected.
- List endpoints accept `limit` and `offset` and return `{ items, total, limit, offset }`.
- Write endpoints require `admin` or `analyst` unless noted.

## Auth

| Method | Path | Role | Notes |
| --- | --- | --- | --- |
| POST | `/auth/login` | public | `{ username, password }`; sets session cookie; 12 attempts / 5 min per IP+user |
| POST | `/auth/logout` | any | clears session |
| GET | `/auth/me` | any | `{ user }` or 401 |
| GET | `/users` | admin | list users (no hashes) |
| POST | `/users` | admin | `{ username, display_name, password, role }`; 409 on duplicate |

## Dashboard

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/dashboard/summary` | One payload for the whole overview: `posture` (score, delta, grade, factor contributions, 30d trend), `kpis` (values, deltas, 14d series), `network_health`, `risk_distribution`, `timeline` (48 hourly buckets by severity), `trends` (90 daily metric rows), `recent_events`, `top_threats` |
| GET | `/health` | public liveness: `{ ok, version, uptime_s }` |

## Network

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/network/topology` | `{ nodes, links, generated_at }`. Nodes carry `threat` (level + label derived from open incidents, suspicious links, open critical vulns) and open vulnerability counts |
| GET | `/network/nodes/:id` | Node detail: identity, `connections` (peers with utilization and suspicious flag), `vulns`, `events`, `incidents` |
| GET | `/network/surface` | Attack surface: internet-facing assets, exposed services (port/proto/name), external link and VPN counts |

## Threat intelligence

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/threats` | Filters: `q` (name, campaign, description, actor), `severity`, `status`, `actor`. Sorted severity then last activity |
| GET | `/threats/:id` | Detail with `mitre_techniques`, `indicators`, 30-day `activity`, `related_incidents` |
| GET | `/threats/actors` | Actor list with threat and indicator counts |
| GET | `/threats/actors/:id` | Actor profile with attributed threats |

## Vulnerabilities

| Method | Path | Role | Notes |
| --- | --- | --- | --- |
| GET | `/vulns` | any | Filters: `q` (CVE, product, description), `severity`, `status`, `exploit` |
| GET | `/vulns/summary` | any | Counts by status and open-by-severity, mean open CVSS, weaponized-open count |
| GET | `/vulns/:id` | any | Detail plus `affected_assets` |
| PATCH | `/vulns/:id` | analyst+ | `{ status: open\|in_progress\|patched\|accepted, note? }` |

## Incidents

| Method | Path | Role | Notes |
| --- | --- | --- | --- |
| GET | `/incidents` | any | Filters: `q`, `status`, `severity` |
| GET | `/incidents/:id` | any | Detail with `timeline`, `evidence`, `actions`, `assets`, `mitre_techniques` |
| PATCH | `/incidents/:id` | analyst+ | `{ status }`; writes a timeline entry |
| POST | `/incidents/:id/notes` | analyst+ | `{ body }` (1-2000 chars); appends to timeline; returns the created timeline row |
| POST | `/incidents/:id/actions` | analyst+ | `{ description }`; appends action + timeline entry; returns the created action |
| PATCH | `/incidents/:id/actions/:actionId` | analyst+ | `{ done }`; toggles checklist item |

## Audit

| Method | Path | Role | Notes |
| --- | --- | --- | --- |
| GET | `/audit` | admin | Newest-first audit log: logins and failures, user creation, vulnerability and incident status changes (with before/after values) |

## Events

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/events` | Filters: `severity`, `category`; `limit` up to 200 |

## Scan ingestion

| Method | Path | Role | Notes |
| --- | --- | --- | --- |
| POST | `/ingest/scan` | analyst+ | Nmap XML (`-oX`) as the request body (`Content-Type: application/xml`) or HaloSentry JSON. Optional `?source=` label. Upsert-only: assets match by IP, then hostname, so incident history survives. Returns run counters, new assets, new CVEs and the posture after the import |
| GET | `/ingest/runs` | any | Last 50 import runs, newest first, with per-run counters |

Accepted bodies:

- Raw Nmap XML. Hosts, addresses, OS matches, open ports and services, traceroute hops and
  vulners-style script tables are read. CVE ids are matched anywhere in the scan; CVSS scores
  come from `<table><elem key="id">…</elem><elem key="cvss">…</elem></table>` blocks when the
  scanner emitted them.
- HaloSentry JSON, either as the whole body or wrapped in `{"xml": "…"}` for Nmap XML.

HaloSentry JSON shape, version 1:

```json
{
  "version": 1,
  "scanned_at": "2026-12-23T12:00:00Z",
  "source": "lab-scan-01",
  "hosts": [
    {
      "ip": "10.0.0.50",
      "hostname": "fin-srv-01",
      "os": "Ubuntu 24.04",
      "status": "up",
      "services": [
        {
          "port": 443,
          "proto": "tcp",
          "state": "open",
          "name": "https",
          "product": "nginx",
          "version": "1.25.3",
          "cves": [{ "cve": "CVE-2026-0001", "cvss": 9.8 }]
        }
      ],
      "links": [{ "target_ip": "10.0.0.1", "kind": "wired", "suspicious": false }]
    }
  ]
}
```

What an import writes:

- Assets: upserted by IP, then hostname. New hosts get a kind inferred from OS and services;
  public IPs with open services are flagged internet-facing. Traceroute hops become router
  assets.
- Services: open ports replace the asset's `exposed_services` list for that scan.
- Vulnerabilities: each CVE id becomes a `vulnerabilities` row linked to the host. Scored
  findings take severity from CVSS; unscored findings park at medium for triage. Existing rows
  keep the analyst's status and score.
- Links: JSON links and traceroute hops become `network_links` rows; duplicates in either
  direction are skipped. Link metrics are placeholders until flow data supplies them.
- Events and audit: one summary event per run plus one event per new critical or high CVE. Every
  run lands in `ingest_runs` and `audit_log`, successful or not.

Posture, KPIs and topology recompute from the database on the next read, so the dashboard
reflects an import immediately.

## Contagion forecast

| Method | Path | Roles | Notes |
| --- | --- | --- | --- |
| GET | `/forecast?hours=` | any | Deterministic 0-72h contagion projection over the live asset graph. `hours` clamps to 1-168, default 72; the grid is hourly |

The response carries:

- `steps[]`: one point per hour with `expected_compromised` (sum of per-node compromise
  probabilities), `likely_compromised` (assets at or above 50%), `critical_infra`
  (probability-weighted criticality of infrastructure), `projected_incidents` and `posture`
  (the live posture formula applied to projected inputs, plus a capped deduction for expected
  compromised mass so the curve decays even when the formula's deductions saturate).
- `nodes[]`: per-asset `p0`, `pmax` and the hourly `series[]` of compromise probability.
- `baseline`: the live posture score and expected compromised mass before projection.
- `ttps`: campaign counts and the technique mix (external access, lateral movement, impact) that
  seeds susceptibility and link weights.

Model inputs, all from live rows: open incidents seed per-asset likelihood; unpatched
vulnerabilities, internet exposure and degraded state set susceptibility; topology links carry
transmission weight (utilization, suspicious flag, vpn/internet kind); active or contained
threat campaigns contribute MITRE technique pressure. There is no randomness and no recovery
term: the horizon answers "if left unmitigated".

The topology view scrubs per-node likelihood; the dashboard panel scrubs projected posture decay
and blast radius.

## Counterfactual sandbox

| Method | Path | Roles | Notes |
| --- | --- | --- | --- |
| GET | `/sandbox/scenarios` | any | Last 50 scenarios, newest first |
| POST | `/sandbox/scenarios` | analyst+ | `{name, interventions?}`; forks the live graph, writes nothing else |
| PATCH | `/sandbox/scenarios/:id` | analyst+ | Replace the intervention set; 409 once committed |
| DELETE | `/sandbox/scenarios/:id` | analyst+ | 409 once committed |
| POST | `/sandbox/run` | any | `{interventions?, scenario_id?, hours?}`; baseline and scenario trajectories plus deltas |
| GET | `/sandbox/recommendations?budget=&k=` | any | Highest-leverage interventions under a capacity budget |
| POST | `/sandbox/scenarios/:id/commit` | analyst+ | Applies interventions to live rows and opens an IR incident; 409 if stale or already committed |
| POST | `/sandbox/scenarios/:id/revert` | analyst+ | Undoes a commit from the snapshot stored at commit time; 409 unless the scenario is committed |
| DELETE | `/sandbox/scenarios/:id` | analyst+ | Active and reverted scenarios; committed ones are kept for the record |

Interventions are `{quarantine: [assetId], sever: [linkId], patch: [vulnId]}`. Quarantine sets
`assets.quarantined`, which suppresses link transmission to 15%. Sever deletes the
`network_links` row. Patch sets the vulnerability to `patched`; only patchable CVEs are
candidates.

`/sandbox/run` returns `baseline_steps` and `scenario_steps` from the same simulation, so the
first point of both equals the live gauge exactly and every difference between the curves is
attributable to the interventions. `delta` carries the end-of-horizon differences and the
largest single-hour blast-radius gap.

`/sandbox/recommendations` runs a sequential greedy: pick the intervention with the largest drop
in expected compromised assets at T+72h, apply it to the working scenario, re-evaluate the rest,
repeat until the capacity budget or `k` runs out. Re-evaluating matters because two interventions
can cover the same path and the second one's leverage drops once the first is in place.

Commit is the only sandbox write. It runs in one transaction: apply the interventions, insert the
incident with its timeline entry and one action per intervention, link the acted-on hosts through
`incident_assets`, mark the scenario committed. Stale ids (asset gone, link deleted, CVE already
patched) fail the whole commit with 409 and roll back.

Every commit stores a `revert_json` snapshot: the exact pre-commit row states (severed link rows
with their original ids, asset ids it quarantined, vulnerability ids with their previous status).
`POST /:id/revert` replays that snapshot in one transaction and marks the scenario `reverted`, so a
committed sever is undoable without guessing. A reverted scenario can then be deleted; a committed
one cannot.

## Cleanup endpoints

Used by the smoke suite to delete what it created, and by analysts retiring records:

| Method | Path | Roles | Notes |
| --- | --- | --- | --- |
| DELETE | `/incidents/:id` | analyst+ | Cascade removes timeline, evidence, actions and asset links |
| DELETE | `/incidents/:id/actions/:actionId` | analyst+ | Leaves a system timeline entry |
| DELETE | `/incidents/:id/timeline/:entryId` | analyst+ | Removes a note or system entry |
| DELETE | `/users/:id` | admin | Sessions cascade; audit keeps the deletion |
| DELETE | `/network/assets/:id` | analyst+ | Clears junctions, links and incident links, nulls event references |
| DELETE | `/ingest/runs/:id` | admin | Removes the run row; hosts stay and delete through their own route |

## Examples

```bash
# login and keep the cookie
curl -c jar.txt -X POST localhost:8090/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"analyst","password":"halosentry-analyst"}'

# dashboard summary
curl -b jar.txt localhost:8090/api/dashboard/summary

# search threats
curl -b jar.txt 'localhost:8090/api/threats?q=mirage&severity=critical'

# move an incident (analyst)
curl -b jar.txt -X PATCH localhost:8090/api/incidents/3 \
  -H 'Content-Type: application/json' -d '{"status":"contained"}'

# viewer gets 403
curl -b viewer.txt -X PATCH localhost:8090/api/incidents/3 \
  -H 'Content-Type: application/json' -d '{"status":"resolved"}'

# ingest a real scan (analyst)
curl -b jar.txt -X POST localhost:8090/api/ingest/scan \
  -H 'Content-Type: application/xml' --data-binary @scan.xml
```
