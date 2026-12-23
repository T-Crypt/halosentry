# HaloSentry

<p align="center">
<svg width="100%" viewBox="0 0 1200 300" xmlns="http://www.w3.org/2000/svg" role="img">
  <title>HaloSentry: local-first security command center, built entirely by a local model on an RTX 4090</title>
  <defs>
    <linearGradient id="hs-bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#0b0f15"/>
      <stop offset="1" stop-color="#07090d"/>
    </linearGradient>
    <linearGradient id="hs-ring" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#22d3ee"/>
      <stop offset="1" stop-color="#8b5cf6"/>
    </linearGradient>
    <linearGradient id="hs-wm" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="#22d3ee"/>
      <stop offset="0.55" stop-color="#5b9dff"/>
      <stop offset="1" stop-color="#a78bfa"/>
    </linearGradient>
    <radialGradient id="hs-glow-c" cx="0.5" cy="0.5" r="0.5">
      <stop offset="0" stop-color="#22d3ee" stop-opacity="0.14"/>
      <stop offset="1" stop-color="#22d3ee" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="hs-glow-v" cx="0.5" cy="0.5" r="0.5">
      <stop offset="0" stop-color="#8b5cf6" stop-opacity="0.12"/>
      <stop offset="1" stop-color="#8b5cf6" stop-opacity="0"/>
    </radialGradient>
  </defs>

  <rect width="1200" height="300" fill="url(#hs-bg)"/>
  <g stroke="#1d2636" stroke-width="1" opacity="0.35">
    <path d="M80 0V300M160 0V300M240 0V300M320 0V300M400 0V300M480 0V300M560 0V300M640 0V300M720 0V300M800 0V300M880 0V300M960 0V300M1040 0V300M1120 0V300"/>
    <path d="M0 60H1200M0 120H1200M0 180H1200M0 240H1200"/>
  </g>
  <circle cx="150" cy="150" r="200" fill="url(#hs-glow-c)"/>
  <circle cx="1040" cy="60" r="220" fill="url(#hs-glow-v)"/>

  <circle cx="150" cy="150" r="62" fill="none" stroke="url(#hs-ring)" stroke-width="2.5" opacity="0.85"/>
  <circle cx="150" cy="150" r="74" fill="none" stroke="#22d3ee" stroke-width="1" opacity="0.25"/>
  <g transform="translate(126,120) scale(0.75)" fill="none" stroke-linejoin="round">
    <path d="M32 4 8 12v18c0 14 10 24 24 30 14-6 24-16 24-30V12L32 4z" stroke="url(#hs-ring)" stroke-width="4"/>
    <circle cx="32" cy="30" r="6" stroke="#22d3ee" stroke-width="3"/>
    <path d="M32 36v10" stroke="#22d3ee" stroke-width="3" stroke-linecap="round"/>
  </g>

  <text x="248" y="140" font-family="Inter, 'Segoe UI', sans-serif" font-size="52" font-weight="700" letter-spacing="9" fill="url(#hs-wm)">HALOSENTRY</text>
  <text x="252" y="174" font-family="Inter, 'Segoe UI', sans-serif" font-size="14" letter-spacing="5" fill="#8b98ab">LOCAL-FIRST SECURITY COMMAND CENTER</text>
  <line x1="248" y1="196" x2="1140" y2="196" stroke="#1d2636"/>

  <g font-family="'JetBrains Mono', ui-monospace, monospace" font-size="11" letter-spacing="1">
    <rect x="248" y="214" width="252" height="30" rx="15" fill="#0f141c" stroke="#1d2636"/>
    <text x="268" y="233" fill="#8b98ab">MODEL  QWEN4-35B-A3B Q6_K</text>
    <rect x="512" y="214" width="196" height="30" rx="15" fill="#0f141c" stroke="#1d2636"/>
    <text x="532" y="233" fill="#8b98ab">SILICON  RTX 4090 24 GB</text>
    <rect x="720" y="214" width="128" height="30" rx="15" fill="#0f141c" stroke="#1d2636"/>
    <text x="740" y="233" fill="#34d399">BUILD  22 MIN</text>
    <rect x="860" y="214" width="150" height="30" rx="15" fill="#0f141c" stroke="#1d2636"/>
    <text x="880" y="233" fill="#34d399">CHECKS  89 PASS</text>
  </g>

  <g opacity="0.8">
    <path d="M1010 70 1080 50M1080 50 1130 95M1130 95 1050 110M1050 110 1120 140M1010 70 1050 110" stroke="#22d3ee" stroke-width="1" opacity="0.35" fill="none"/>
    <path d="M1050 110 1150 70" stroke="#fbbf24" stroke-width="1.2" stroke-dasharray="5 5" fill="none"/>
    <circle cx="1010" cy="70" r="3.5" fill="#22d3ee"/>
    <circle cx="1080" cy="50" r="3.5" fill="#5b9dff"/>
    <circle cx="1130" cy="95" r="3.5" fill="#22d3ee"/>
    <circle cx="1050" cy="110" r="4.5" fill="#0f141c" stroke="#ff4d6d" stroke-width="1.5"/>
    <circle cx="1120" cy="140" r="3.5" fill="#34d399"/>
    <circle cx="1150" cy="70" r="3" fill="#fbbf24"/>
  </g>
</svg>
</p>

HaloSentry is a self-contained security command center: a React single-page client over an Express
API with SQLite persistence. Posture scoring, a live network topology, threat intelligence with
MITRE ATT&CK mappings, a vulnerability inventory and an incident workflow. Every number on screen
comes from the database through the API. All data is synthetic and labeled as such.

The entire application was built by Qwen4-35B-A3B Q6_K. One local model, one RTX 4090, and no
frontier model touched any file in this repository. This repo is also a research record of what
local inference produced in a single working session.

## Research notes

### Premise

No frontier model ever touches this software. No cloud codegen, no hosted autocomplete, no
API-billed reviewer. A local open-weights model on the operator's own hardware wrote the
architecture, the code, the tests and the docs, and verified each claim by running it.

The claim under test: one local model session can deliver production-shaped software, and the
residual defects are visual tuning and platform trivia rather than architectural mistakes.

### Method and timeline

One session on aphotic (RTX 4090, 24 GB), model served locally through llama-swap. Times are MST
on 2026-12-23 and come from the session record, not from memory.

| Time | Milestone |
| --- | --- |
| 12:55 | Brief arrives: scope, stack requirements, deliverables |
| 12:58 | Environment surveyed, stack decided, architecture written |
| 13:12 | First build compiles. First smoke run scores 61 of 63 |
| 13:17 | First tested delivery: 63 of 63 API checks, 12 screenshots reviewed |
| 13:24 | Review brief. Five fixes: error boundary, audit log, real ids, unit tests, pagination |
| 13:26 | Review pass done: 72 of 72 API checks, 17 of 17 unit tests |
| 13:26 | Registry conflict check, rename to HaloSentry, repo moved under ~/projects |

Twenty-two minutes from brief to first tested delivery. Seven more minutes to the hardened pass.
Naming, registry checks and this document added about ten minutes on top.

### First impressions

Written from the build log, before hindsight smoothed anything out.

- The first render composed correctly. Dashboard, charts and topology drew on the first build and
  nothing fought the stylesheet.
- The first screenshot pass caught five bugs that reasoning had missed: dead space in the
  dashboard grid, a clipped donut legend, an oversized gauge, a clustered force layout, and a
  seeded trend that disagreed with the live score. Pixels found what review had not.
- The API was right on first contact. Both smoke failures were platform facts, not design errors:
  `require()` does not exist in an ES module, and `node:sqlite` reports constraint violations as
  `ERR_SQLITE_ERROR`, not `SQLITE_CONSTRAINT_UNIQUE`.
- The unit tests caught two wrong assumptions in my own test code: strict equality against `-0`,
  and expecting a score floor of 0 when the factor caps sum to 74, so the real floor is 26.
- Verdict: architecture held from the first commit. Everything that needed fixing was surface or
  platform.

### What one session produced

| Measure | Count |
| --- | --- |
| TypeScript and TSX source files | 47 |
| Lines of TypeScript and TSX | 6,925 |
| API route modules | 8 |
| API smoke checks | 72 passing |
| Unit tests | 17 passing |
| Chart and graph libraries used | 0 |
| Runtime dependencies | Express only |

## Screens

![Dashboard](docs/screens/dashboard.png)

![Network topology](docs/screens/network.png)

![Threat intelligence](docs/screens/threats.png)

![Incident detail](docs/screens/incidents.png)

## Run it

Requires Node.js 20.12 or newer. The server uses `node:sqlite` and `process.loadEnvFile`.

```bash
npm install
cp .env.example .env
openssl rand -hex 32   # paste the result into SESSION_SECRET in .env
```

Development, two processes:

```bash
npm run dev        # API on :8090, Vite on :5173 with an /api proxy
```

Production shape, one process:

```bash
npm run build
npm start          # Express serves dist/ and the API on :8090
```

Open http://127.0.0.1:8090. The database creates and seeds itself on first run at
`server/data/halosentry.db` in WAL mode. Delete that file to reseed.

Demo accounts. The login page has buttons that fill them in.

| Role | Username | Password | Can |
| --- | --- | --- | --- |
| Admin | `admin` | `halosentry-admin` | everything, plus user management |
| Analyst | `analyst` | `halosentry-analyst` | change incident and vulnerability state, add notes and actions |
| Viewer | `viewer` | `halosentry-viewer` | read-only |

## Test it

```bash
npm run typecheck   # tsc across client, server and tests
npm run test:unit   # 17 unit tests: posture formula, validators, force layout
npm test            # 72-check API smoke test against a running server
node scripts/shoot.mjs   # screenshots into shots/ (optional; needs playwright-core, set WEB_SHOT_DIR/CHROME_PATH if defaults do not fit)
```

## Documentation

- `docs/ARCHITECTURE.md` — decisions, reasons, and known limitations
- `docs/API.md` — every endpoint, filters and roles
- `docs/DATABASE.md` — schema and access control
- `docs/TESTING.md` — full test results and what the screenshot pass caught

## Prose and attribution

Prose in this repo follows the stop-slop skill: `/skill:stop-slop`.

The entire application, including the documentation and the test suite, was built by
Qwen4-35B-A3B Q6_K running locally on an RTX 4090. No frontier model touched this software.