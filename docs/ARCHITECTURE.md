# HaloSentry architecture

## Goals

A security operations console that feels like a product, not a dashboard template: real
persistence, real auth and RBAC, a real API, and a visual identity of its own. Everything the
UI shows comes from the database through the API.

## Shape of the system

```
browser (React SPA)
   |  fetch /api/*  (HttpOnly session cookie)
   v
Express API (server/index.ts)
   |  route modules under server/routes/
   |  auth middleware: requireAuth, requireRole
   v
node:sqlite (server/data/halosentry.db, WAL)
```

One process serves both the API and the built client (`dist/`) in production. In development,
Vite serves the client on :5173 and proxies `/api` to Express on :8090.

## Decisions and reasons

### Why `node:sqlite` instead of a database server or an ORM

The brief asks for a persistent database without inflating the install. `node:sqlite` ships with
Node 22+ (stable in 26), needs no native compilation and no daemon. WAL mode gives concurrent
readers with one writer, which matches a single-instance console. All queries are parameterized
statements; there is no string interpolation of user input into SQL anywhere (filters bind `?`
placeholders).

Trade-off: one writer at a time and a single file. A multi-instance deployment would swap the
access layer for Postgres; the route code already goes through small query helpers (`qGet`,
`qAll` in `server/db.ts`) so that swap is localized.

### Why Express 4 and tsx instead of Next.js

The client is an authenticated console with no SEO and no server rendering needs. A static SPA
plus a plain API server is less machinery than a Next.js app router with route handlers, and it
keeps the API independently testable (the smoke test hits the running server over HTTP).

### Why hand-rolled SVG charts and a custom force layout

Chart libraries (Recharts, ECharts, vis-network) each impose a visual language and a bundle. The
evaluation criterion is visual identity, so every chart is written against the design tokens:
`PostureGauge`, `ThreatTimeline`, `RiskDonut`, `TrendChart`, `Sparkline`, and the topology graph
in `NetworkGraph.tsx` with a Fruchterman-Reingold layout in `lib/force.ts` (deterministic seed,
so reloads do not reshuffle the map). Zoom and pan are implemented directly on the SVG with a
viewBox transform, which also makes touch panning work through pointer events.

### Auth model

- Passwords: scrypt (64-byte key, 16-byte per-user salt), compared with `timingSafeEqual`.
- Sessions: 32-byte random token, only its SHA-256 stored in `sessions`; cookie is HttpOnly,
  SameSite=Lax, 24h expiry. Opaque tokens avoid JWT key management on a single server.
- RBAC: three roles. `viewer` reads; `analyst` additionally writes incident notes, actions and
  status, and vulnerability status; `admin` additionally manages users. Enforced server-side in
  middleware (`requireRole`) and mirrored in the UI (write controls hide for viewers).
- Login throttling: 12 attempts per 5 minutes per IP+username, in memory.

### Input validation and error handling

`server/validate.ts` parses and bounds every query parameter and body field (`vStr`, `vEnum`,
`vInt`, `qStr`, `qEnum`, `qInt`). Failures throw `AppError(400)`. A single error middleware
converts anything else to a 500 with a generic message and logs the detail server-side, so stack
traces never reach the browser. JSON bodies are capped at 128 KB.

### Posture score

The score is computed per request, not stored:

```
score = clamp(100
  - min(24, criticalOpen*3 + highOpen*1)
  - min(18, openIncidents*2.5)
  - min(12, offline*1.5 + degraded*0.75)
  - min(20, (100 - meanAssetRisk) * 0.2)
, 0, 100)
```

Each term is returned as a "score contribution" so the gauge can explain itself. The 90-day
`daily_metrics` table carries a seeded posture series for the trend chart and 7-day deltas; the
seed walk is calibrated to end near the score the live formula produces, so gauge and trend agree.

### Scan ingestion without dependencies

Real scans arrive as Nmap XML or as structured JSON. Parsing is hand-rolled in
`server/ingest.ts` so the runtime dependency list stays Express-only: Nmap XML is
machine-generated and shallow, so a bounded regex pass over `<host>` blocks covers hosts,
addresses, open ports, OS matches, traceroute hops and vulners-style CVE tables. CVE ids are
matched anywhere in a scan; CVSS scores come from vulners `<table>` blocks when present, and
unscored findings park at medium severity for triage.

The apply step is upsert-only and matches assets by IP first, then hostname, so asset ids stay
stable and `incident_assets`, `asset_vulnerabilities` and incident timelines survive re-imports.
Schema additions ride `CREATE TABLE IF NOT EXISTS` in `schema.sql`; added columns use a guarded
`ALTER TABLE` in `server/db.ts`, so an existing database migrates on boot.

### Contagion forecast: discrete-time, strongest-path, no randomness

`server/forecast.ts` is a pure module over database rows. Each hour, a node's compromise
probability grows by `rate * max(neighbour weights * their probability) * (1 - P)`: the
strongest path wins, so a node falls because of its worst neighbour and the curve stays bounded
and explainable. Seeds come from open incidents; susceptibility from unpatched vulnerabilities,
internet exposure and degraded state; link weight from utilization, the suspicious flag and
vpn/internet kind; MITRE technique pressure from active or contained campaigns widens lateral
reach and seeds internet-facing hosts hotter.

Two decisions worth naming. Inflow is `max`, not a sum: summed neighbour pressure explodes on
dense graphs and hides which link to cut. And the projected posture reuses `computePosture()`
with projected inputs, plus one capped deduction for expected compromised mass: the live formula's
own deductions saturate on unhealthy deployments, and without the extra term the decay curve
would be flat exactly where analysts need to see it. Everything is deterministic, so the smoke
test can assert two calls return identical bytes and the unit tests can assert the invariants
(bounds, monotone blast, non-climbing posture, distance decay).

### Counterfactual sandbox: fork by value, commit by transaction

A scenario stores only its intervention ids (`server/schema.sql`, `sandbox_scenarios`). Every run
rebuilds the forecast input from live rows and applies the interventions to a clone, so a scenario
is a view of the world at run time, not a copy of it; staleness is detected at commit (409), when
the ids must still exist, rather than guarded at fork time. Commit is the only sandbox write: one
transaction applies quarantine/sever/patch, opens the incident with a timeline entry and one
action per intervention, links the acted-on hosts through `incident_assets`, and marks the
scenario committed. Nothing else in the app reads `sandbox_scenarios`.

Every commit also stores a `revert_json` snapshot of the exact rows it changes: severed link rows
with their original ids, the assets it quarantined, the vulnerabilities it patched with their
previous status. `POST /:id/revert` replays that snapshot in one transaction and marks the scenario
`reverted`, so the destructive part of a commit (sever) is undoable without re-adding rows by hand.
A reverted scenario is deletable; a committed one is kept for the record.

Recommendations are a sequential greedy over leverage, re-evaluated after each pick, because two
interventions can cover the same path. Leverage is the drop in expected compromised assets at the
horizon plus half a weight times the average assets kept uncompromised across the horizon (the area
between baseline and scenario curves). The delay term is what keeps the optimizer honest when no
single intervention prevents eventual saturation: every candidate ties at zero end-of-horizon delta
and the one buying the most hours of warning still ranks first. The weight is low enough that a
real end-of-horizon drop always outranks delay noise. The budget is uniform cost in
responder-capacity units; only CVEs with a vendor patch are patch candidates. Greedy rather than
exact knapsack: deterministic, explainable, and good enough for a console-sized candidate set.
`tests/adversarial.test.ts` checks the first pick against brute force on both fixture shapes.

Reconciliation is a contract, not a coincidence: hour 0 of every projection is the live posture
score by construction (`server/forecast.ts` special-cases hour 0), the live baseline uses the
dashboard's distinct-row vulnerability counts, and the per-asset junction counts stay separate
because the projection needs exposure mass per host. `tests/forecast.test.ts` and the smoke suite
both assert gauge == forecast T+0 == sandbox baseline.

## Frontend structure

```
client/src/
  api.ts            fetch wrapper, typed errors, cookie credentials
  auth.tsx          AuthProvider + useAuth (session bootstrap, login, logout)
  lib/              constants (colors, labels), formatters, force layout, useApi hook
  components/       Layout (sidebar/topbar), ui primitives (Panel, Drawer, toasts, states),
                    charts/, NetworkGraph
  pages/            Login, Dashboard, Network, Threats, Vulnerabilities, Incidents, IncidentDetail,
                    Ingest
shared/types.ts     API DTOs imported by both server and client
```

`useApi` is the single data hook: abortable fetch, loading/error state, manual reload. Mutations
go through `api.post/patch` and reload the affected resource; failures surface as toasts.

Route content is wrapped in an `ErrorBoundary` (reset per pathname) so a render error in one
chart shows a retry panel instead of white-screening the console.

State handling notes:

- Loading states are skeletons sized to each panel, not spinners.
- Empty states carry a hint about which filter to loosen.
- Error states carry a retry that re-runs the request.
- Reduced motion is respected (`prefers-reduced-motion` disables shimmer, pulses and dash
  animation).

## Security notes

- No secrets in the repository. `SESSION_SECRET` comes from the environment (`.env`, gitignored);
  production exits at boot if it is missing.
- Security headers on every response (`X-Content-Type-Options`, `X-Frame-Options`,
  `Referrer-Policy`, `Cache-Control: no-store` for API). A CSP is set when serving `dist/`.
- SQL is fully parameterized; identifiers are literals.
- Role checks run before handlers, not inside them.

## Known limitations

1. **Login rate limiting is per-process memory.** Fine for one instance; a deployment with
   several replicas needs Redis or equivalent.
2. **No CSRF token.** Writes are JSON-only with SameSite=Lax cookies, which covers the common
   cases; a form-encoded endpoint would need a token.
3. **Batch ingestion, not live.** Scan import updates assets, links, CVEs and posture on read,
   but there is no streaming pipeline; a production version would push events over SSE or
   WebSocket. Imported link metrics are placeholders (1000 Mbps, 0.4 utilization) until flow
   data supplies them.
4. **Single-writer database.** SQLite is the right size for a console, not for multi-node.
5. **Force layout runs on the main thread.** 50 nodes settle in about 30 ms; a graph an order of
   magnitude larger would need a worker or a WebGL renderer.
6. **Session cleanup.** Expired sessions are deleted lazily on read; a periodic sweep would keep
   the table tidy under churn.
7. **Audit depth.** `audit_log` records who changed what across entities (logins, user creation,
   vulnerability and incident status changes with before/after values). Per-incident narrative
   history lives in `incident_timeline`. A production deployment would ship both to an external
   SIEM rather than keeping them in the app database.
8. **Forecast coefficients are hand-set, not fitted.** The contagion model trades calibration for
   explainability: every rate, seed weight and link weight is a constant in `server/forecast.ts`.
   Projections are relative risk ranking over a fixed horizon, not calibrated probabilities; a
   version that learned coefficients would need observed outbreak data the schema does not keep.
9. **Revert restores rows, not incidents.** A reverted commit puts live rows back exactly, but the
   incident it opened stays open for an analyst to resolve; the timeline records the revert. A
   committed sever is undoable only while the original link id is free: a link recreated under a
   recycled id would be overwritten by the snapshot replay.