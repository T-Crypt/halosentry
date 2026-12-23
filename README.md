# HaloSentry

<p align="center">
  <img src="banner.svg" alt="HaloSentry: local-first security command center, built entirely by a local model on an RTX 4090">
</p>

HaloSentry is a self-contained security command center: a React single-page client over an Express
API with SQLite persistence. Posture scoring, a live network topology, threat intelligence with
MITRE ATT&CK mappings, a vulnerability inventory, an incident workflow, scan ingestion, a
predictive contagion model and a counterfactual sandbox. Every
number on screen comes from the database through the API. Seeded data is synthetic and labeled.

The entire application was built by Qwen4-35B-A3B Q6_K. One local model, one RTX 4090, no frontier
model touched a file here. [Halocline](https://github.com/T-Crypt/halocline) serves the model on
that machine. This repo is a research record of one working session of local inference.

## Research notes

### Premise

No frontier model ever touches this software. No cloud codegen, no hosted autocomplete, no
API-billed reviewer. A local open-weights model on my own hardware wrote the architecture, the
code, the tests and the docs, and verified each claim by running it.

The claim under test: one local model session can deliver production-shaped software. The defects
it left behind were visual tuning and platform trivia, not architecture.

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

- Dashboard, charts and topology drew on the first build; nothing fought the stylesheet.
- The first screenshot pass caught five bugs that reasoning had missed: dead space in the
  dashboard grid, a clipped donut legend, an oversized gauge, a clustered force layout, and a
  seeded trend that disagreed with the live score.
- The API was right on first contact. Both smoke failures were platform facts: `require()` does not
  exist in an ES module, and `node:sqlite` reports constraint violations as `ERR_SQLITE_ERROR`,
  not `SQLITE_CONSTRAINT_UNIQUE`.
- The unit tests caught two wrong assumptions in my own test code: strict equality against `-0`,
  and expecting a score floor of 0 when the factor caps sum to 74, so the real floor is 26.
- The architecture held from the first commit. Every fix was surface or platform.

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

Live captures from the seeded demo at 1440x900. The numbers move with the database: reseed and
every shot changes.

Dashboard: posture gauge, 30-day trend, score contributions and the projected contagion panel.

![Dashboard](docs/screens/1.0.0/dashboard.png)

Network topology with the horizon scrubber at T+0. Node fill and rings show projected compromise
likelihood; a ring marks 50% and above.

![Network topology](docs/screens/1.0.0/network.png)

Threat intel with a campaign open: MITRE technique chips, 30-day activity and related incidents.

![Threat intelligence](docs/screens/1.0.0/threats.png)

Vulnerability inventory with the detail drawer: remediation, affected assets and per-host risk.

![Vulnerabilities](docs/screens/1.0.0/vulnerabilities.png)

Incident detail: investigation timeline, evidence records, workflow state and remediation actions.

![Incident detail](docs/screens/1.0.0/incidents.png)

Sandbox with three quarantine picks dropped in: baseline against scenario curves, end-of-horizon
deltas and the ranked recommendation list.

![Counterfactual sandbox](docs/screens/1.0.0/sandbox.png)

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

Open http://127.0.0.1:8090. The first run creates and seeds the database at
`server/data/halosentry.db` in WAL mode. Delete that file to reseed.

## Ingest real scans

The seeded dataset is synthetic. Point HaloSentry at a real scan and the assets, topology links,
CVE exposure and posture score update on the next read. Incident history and analyst triage
survive every re-import: assets match by IP, then hostname, so ids stay stable.

```bash
curl -b jar.txt -X POST localhost:8090/api/ingest/scan \
  -H 'Content-Type: application/xml' --data-binary @scan.xml
```

The Ingest page accepts a file upload or pasted output. Nmap XML (`nmap -oX`) and a structured
JSON format are both supported; `docs/API.md` documents the JSON shape and what an import writes.

## Predictive contagion

The topology is not a snapshot. HaloSentry runs a deterministic contagion model over the live
asset graph: open incidents seed compromise, unpatched vulnerabilities and internet exposure set
how easily a host falls, topology links carry how fast it travels, and active threat campaigns
contribute MITRE technique pressure. Over a 0-72 hour horizon with nothing mitigated, the model
projects per-node compromise likelihood, blast radius and posture decay.

The Network page carries a horizon scrubber: node fill and rings show projected likelihood at
the scrubbed hour, a ring means at or above 50%. The dashboard's "Projected contagion" panel
scrubs the same horizon: posture decay against blast radius, with readouts at the cursor. All
invariants (bounds, monotonicity, determinism) are covered by unit and smoke tests.

```bash
curl -b jar.txt 'localhost:8090/api/forecast?hours=72'
```

## Counterfactual sandbox

Test containment before acting on it. The Sandbox page forks the live graph into a what-if
scenario: quarantine hosts, sever links, patch CVEs, then run the same 72-hour model against the
unmitigated baseline. Two charts show baseline against scenario; readouts carry the end-of-horizon
deltas. A recommendation engine ranks the highest-leverage interventions under a responder
capacity budget, and "Add top k" drops them into the scenario. Committing is the only write: it
applies the interventions to live state and opens an incident response plan with one action per
intervention. Every commit stores a snapshot, so `POST /api/sandbox/scenarios/:id/revert` puts live
state back exactly if the plan turns out wrong. Viewers can run scenarios; only analysts and
admins write.

```bash
curl -b jar.txt 'localhost:8090/api/sandbox/recommendations?budget=3&k=3'
```

Demo accounts. The login page has buttons that fill them in.

| Role | Username | Password | Can |
| --- | --- | --- | --- |
| Admin | `admin` | `halosentry-admin` | everything, plus user management |
| Analyst | `analyst` | `halosentry-analyst` | change incident and vulnerability state, add notes and actions |
| Viewer | `viewer` | `halosentry-viewer` | read-only |

## Test it

```bash
npm run typecheck   # tsc across client, server and tests
npm run test:unit   # 59 unit tests: posture, validators, force layout, scan parsing, contagion and adversarial invariants
npm test            # 134-check API smoke test against a running server; cleans up after itself

bash scripts/verify-release.sh [ref] [port]   # clean-room gate: fresh clone of a ref,
                                              # npm ci, typecheck, unit, build, from-zero
                                              # boot and smoke; exits non-zero on any failure
node scripts/shoot.mjs   # screenshots into shots/ (optional; needs playwright-core, set WEB_SHOT_DIR/CHROME_PATH if defaults do not fit)
```

## Documentation

- `docs/ARCHITECTURE.md`: decisions, reasons and known limitations
- `docs/API.md`: every endpoint, filters and roles
- `docs/DATABASE.md`: schema and access control
- `docs/TESTING.md`: full test results and what the screenshot pass caught

## Prose and attribution

Prose in this repo follows the stop-slop skill: active voice, specific claims, no filler.

The entire application, including the documentation and the test suite, was built by
Qwen4-35B-A3B Q6_K running locally on an RTX 4090. [Halocline](https://github.com/T-Crypt/halocline)
serves the model on that machine. No frontier model touched this software.