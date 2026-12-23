# AEGIS

Advanced Cybersecurity Intelligence & Threat Visualization Platform.

AEGIS is a self-contained security operations console: a React single-page client over a real
Express + SQLite backend. It shows an organization's security posture, an interactive network
topology, threat intelligence with MITRE ATT&CK mappings, a vulnerability inventory and an
incident investigation workflow. All data is synthetic and clearly labeled.

![Dashboard](docs/screens/dashboard.png)

## What it does

- **Dashboard** — composite posture score with contributing factors, KPI cards with 14-day
  sparklines, 48-hour detection timeline stacked by severity, risk distribution donut, network
  health, 90-day incident trend and a live event feed.
- **Network topology** — force-directed graph of 50 assets with per-class glyphs, threat rings,
  animated suspicious links, wheel zoom, drag pan, hover tooltips and a node inspector drawer
  (connections, vulnerabilities, incidents, recent events).
- **Threat intelligence** — searchable threat records with severity, campaign, MITRE techniques,
  30-day activity, indicators of compromise with confidence, fictional threat-actor profiles and
  an attack-surface summary.
- **Vulnerability management** — CVE inventory with CVSS bars, exploit maturity, affected assets,
  remediation status and role-gated status changes.
- **Incident center** — investigation timeline, evidence records, remediation checklists, analyst
  notes and a status workflow. All writes are audited into the incident timeline.

## Stack

| Layer | Choice | Why |
| --- | --- | --- |
| Client | React 18 + TypeScript + Vite | Fast dev loop, typed components |
| Styling | Tailwind CSS v4 + hand-written CSS layer | Design tokens in `@theme`, custom charts need raw SVG anyway |
| Charts / graph | Hand-rolled SVG (no chart library) | Distinctive visual identity, full control of hover and zoom behavior |
| API | Express 4 (TypeScript, run by tsx) | Small, well-understood middleware model |
| Database | SQLite via Node's built-in `node:sqlite` | Real persistence, zero native build steps |
| Auth | scrypt hashes, opaque session tokens in DB, HttpOnly cookies, role middleware | No JWT library needed for one server |

See `docs/ARCHITECTURE.md` for the full reasoning, `docs/API.md` for endpoints and
`docs/DATABASE.md` for the schema.

## Install and run

Requires Node.js 20.12 or newer (the server uses `node:sqlite` and `process.loadEnvFile`).

```bash
npm install
cp .env.example .env
# put a real secret in .env:
openssl rand -hex 32   # paste into SESSION_SECRET
```

### Development (two processes)

```bash
npm run dev        # API on :8090 + Vite dev server on :5173 with /api proxy
```

Open http://127.0.0.1:5173.

### Production-style (one process)

```bash
npm run build      # emits dist/
npm start          # Express serves dist/ and the API on :8090
```

Open http://127.0.0.1:8090.

The database is created and seeded automatically on first run at `server/data/aegis.db`
(WAL mode). Delete the file to reseed.

## Demo accounts

| Role | Username | Password | Can |
| --- | --- | --- | --- |
| Admin | `admin` | `aegis-admin` | everything, plus user management |
| Analyst | `analyst` | `aegis-analyst` | change incident and vulnerability state, add notes/actions |
| Viewer | `viewer` | `aegis-viewer` | read-only |

The login page has buttons that fill these in.

## Testing

```bash
npm run typecheck   # tsc for client and server
npm run test:unit   # unit tests for posture formula, validators, force layout
npm test            # 72-check API smoke test against a running server
node scripts/shoot.mjs   # headless-browser screenshots into shots/
```

`scripts/smoke.mjs` exercises auth, RBAC (403 paths), validation (400 paths), every read
endpoint, the write paths (notes, status changes, action toggles, user creation), pagination and
the audit log. Latest run: 72 passed, 0 failed; 17 unit tests passing. Results in
`docs/TESTING.md`.

## Known limitations

Documented in full in `docs/ARCHITECTURE.md` under "Known limitations". Short version:

- Sessions are in-database but login rate limiting is per-process memory.
- No CSRF token (SameSite=Lax cookies plus JSON-only writes); a production deployment behind a
  browser-exposed form endpoint would add one.
- The force layout recomputes on data change; no live streaming updates (data is a snapshot).
- Single SQLite file; multi-instance deployments need a real database server.