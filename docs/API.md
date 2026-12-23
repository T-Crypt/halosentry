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
```