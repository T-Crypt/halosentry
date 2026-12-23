# HaloSentry testing results

Run date: 2026-12-23. Environment: Node v26.8.2, Linux, headless Chromium (Playwright) for UI
checks.

## Type checks

```
npx tsc --noEmit -p tsconfig.json         # client: clean
npx tsc --noEmit -p tsconfig.server.json  # server: clean
npx vite build                            # production build: clean (264 KB JS, 79 KB gzip)
```

## API smoke test

`node scripts/smoke.mjs` against a freshly seeded server. **72 passed, 0 failed.**

Coverage:

- Auth: login for all three roles, wrong password 401, `/auth/me`, logout clears the session.
- RBAC: viewer gets 403 on vulnerability patch, incident notes and user list; analyst 200 on the
  same writes; admin 201 on user creation and 409 on duplicates.
- Validation: bad severity enum 400, bad vulnerability status 400, empty note 400, unknown node
  404.
- Dashboard summary shape: posture range and four contributing factors, 48 timeline buckets,
  90 trend days, four risk bands, 14-point KPI series, recent events, top threats.
- Topology: 50 nodes, 65 links, threat-flagged nodes present, suspicious link present, node
  detail with connections and threat label.
- Threats: list, search, detail with techniques/indicators/30-day activity, actors list and
  profile.
- Vulnerabilities: list, summary, detail with affected assets.
- Incidents: list, detail with timeline/evidence/actions/assets, note posted by analyst appears
  in the timeline, status change, action toggle.
- Events: list and severity filter.
- Static client served with the app shell.

Full output: `smoke-final.log` in the project root.

## Unit tests

`npm run test:unit` runs the Node built-in test runner over `tests/` (17 tests, all passing):

- `posture.test.ts` — the composite score formula: clean estate scores 100, deductions sum to the
  score, monotonicity in open criticals, per-factor caps, floor at 26 (caps sum to 74).
- `validate.test.ts` — bounds and error paths for every validator and query-param helper.
- `force.test.ts` — topology layout: deterministic across runs, finite and in-bounds positions,
  no collapsed nodes, linked nodes closer than unlinked ones.

## UI verification

`node scripts/shoot.mjs` drives headless Chromium through login and every page at 1440x900 and
390x844, capturing screenshots into `shots/` and failing on any browser console error or page
exception.

Result: 12 screenshots, one console message: the expected 401 from the pre-login `/auth/me`
session probe. No page errors.

Pages verified visually:

- Login (desktop and mobile)
- Dashboard (desktop and mobile): KPI strip, posture gauge, 48h timeline, risk donut, network
  health, 90-day trends, top threats, event feed
- Network topology desktop and mobile, node inspector drawer
- Threat intel list + detail tabs (overview, indicators, actor)
- Vulnerability table + detail drawer
- Incident list + full detail page (timeline, evidence, workflow, actions, notes)

Fixes made after the first screenshot pass:

1. Dashboard grid left dead space under the timeline; replaced with balanced masonry columns.
2. Risk donut legend clipped in narrow panels; donut now stacks above the legend via container
   query.
3. Posture gauge scaled to panel width; capped at 288 px.
4. Force layout clustered nodes; retuned repulsion/gravity so the graph fills the canvas.
5. Seeded posture trend did not match the live-computed score; recalibrated the seed walk.

## Not tested

- Multi-browser rendering (Firefox/WebKit available in the Playwright cache but not run).
- Load/performance under concurrency; single-user flows only.
- Real ingestion (no collectors exist; data is seeded).
## Scan ingestion (added 2026-12-23)

Unit coverage, `tests/ingest.test.ts` (12 tests):

- Nmap XML extraction: hosts, IPv4 and MAC addresses, hostnames, OS matches, open ports with
  closed ports dropped, vulners script tables (CVE id plus CVSS), traceroute hops.
- Rejection paths: non-scan input, hosts without an IPv4 address.
- JSON format: accepted shape with links and scored CVEs; bad status, bad version, bad ip and
  empty host list all rejected.
- Body routing: raw XML, XML-in-JSON wrapper, JSON strings, neither.
- Pure helpers: CVSS to severity mapping including the unscored-at-medium rule, asset kind
  inference, RFC1918 and link-local ranges, risk-score bounds.

Smoke coverage, 13 new checks against a live server:

- XML ingest accepted with per-run counters; three fixture hosts seen.
- Imported host and traceroute-hop assets visible in topology; imported link present.
- Imported CVE listed in the vulnerability inventory.
- Incident history preserved across ingest (incident count unchanged).
- Re-ingest updates hosts without duplicating them.
- Viewer ingest 403, malformed XML 400, JSON ingest accepted, run history listed.

Current totals: 29 unit tests, 85 smoke checks, all passing on Node v26.8.2.

## Contagion forecast (added 2026-12-23)

Unit coverage, `tests/forecast.test.ts` (13 invariant tests):

- Determinism: two runs over the same input produce byte-identical results.
- Bounds: every probability in [0,1], every posture in [0,100], blast counts within asset count.
- Monotonicity under "unmitigated": compromise mass and per-node likelihood never shrink;
  projected posture never climbs; projected incidents never fall.
- Empty graph: flat projection equal to the posture formula on zero inputs.
- Isolated seeded node stays put without links; on a chain, compromise travels and decays with
  distance.
- Sensitivity: open critical vulnerabilities raise peak likelihood; suspicious or congested
  links and lateral-movement techniques spread faster and farther; internet-facing assets seed
  hotter.
- Horizon grid: hourly points, `hours` parameter honored and clamped to 1-168.
- Posture decay: projection starts below the live baseline and keeps falling over the horizon.

Smoke coverage, 8 new checks against a live server: viewer-readable, 73-step hourly grid,
bounded probabilities and posture, monotone blast radius, non-increasing posture, byte-identical
responses across calls, and the `hours` parameter.

Current totals: 42 unit tests, 93 smoke checks, all passing on Node v26.8.2.

## Counterfactual sandbox (added 2026-12-23)

Unit coverage, `tests/sandbox.test.ts` (10 tests):

- Empty intervention spec reproduces the baseline byte-for-byte; `applyInterventions` never
  mutates its input.
- Quarantine, sever and patch each land on the intended asset, link and vulnerability count.
- Quarantining the seed shrinks expected compromised mass at every hour; severing the bridge
  isolates the far node; patching a critical CVE lowers that asset's peak likelihood.
- T+0 posture equals the live baseline to the digit even with seeded mass.
- Recommendations are deterministic, respect budget and k, rank sequentially, and applying them
  beats the unmitigated baseline at T+72h.
- Quarantining every asset pins the blast near the seed.

The forecast suite gained a reconciliation test: `steps[0].posture === baseline.posture`, because
the dashboard gauge, the forecast's first point and the sandbox baseline must agree.

Smoke coverage, 14 new checks against a live server: viewer read-only on scenarios, analyst
create, both curves returned with a 73-step grid, T+0 reconciliation against the baseline and
against `GET /api/dashboard/summary`, blast shrink under quarantine, budget and k honored,
commit creating an incident with actions and timeline, second commit 409, the live asset showing
`quarantined` after commit, and viewer commit 403. The smoke re-run on the same database is
clean: the incident-detail checks pick an incident that carries assets rather than the newest
committed plan.

Current totals: 52 unit tests, 107 smoke checks, all passing on Node v26.8.2.

## Adversarial stress pass (added 2026-12-23)

`tests/adversarial.test.ts` (7 tests) probes the corners the happy-path suites do not:

- **Hour boundaries T+0..T+72** on a ring-plus-clique graph with a self-loop, parallel links and an
  external node: every step finite, blast and likely mass inside [0, node count], posture inside
  [0, 100] and non-increasing, T+0 reconciled with the live gauge, per-node probability steps
  bounded by one, and byte-identical reruns.
- **Horizon prefix invariance**: a 24h or 48h run is exactly the leading slice of a 72h run, over
  the model and over HTTP.
- **Degenerate topologies**: severing every link pins the blast at the seed; a lone self-loop is a
  bounded logistic curve out to 168h; quarantining every node slows the spread without freezing it.
- **Intervention algebra**: applying the same spec twice is a fixed point, in rows and in curves.
- **Optimizer calibration**: on a fixture where every intervention only delays saturation (both
  curves saturate by T+72h), the greedy still produces recommendations, its first pick equals the
  brute-force best single under the leverage score, the delay term carries the ranking, and the
  picked intervention demonstrably lowers T+24 while leaving T+72 unchanged. On a prevention
  fixture the first pick equals the brute-force optimum and the applied pair ends no worse than
  the baseline.

Smoke cleanup: the suite now captures a baseline (scenario, incident, user, run and topology
counts plus node ids) before writing anything and deletes exactly what it created at the end —
committed scenarios reverted then deleted, created incidents deleted, notes and actions deleted,
toggled actions restored, incident and vulnerability statuses restored, smoke users, scan-imported
assets and ingest runs deleted. Final checks assert the instance matches the baseline, so three
consecutive runs against one database each pass with no residue. This also drove two real fixes:
`DELETE /api/incidents/:id`, `/actions/:id`, `/timeline/:entryId`, `DELETE /api/users/:id`,
`DELETE /api/network/assets/:id` and `DELETE /api/ingest/runs/:id` exist for cleanup, and ingest
now reports router placeholder assets it creates for link targets in `new_assets` (previously
invisible to callers, and to cleanup).

Current totals: 59 unit tests, 134 smoke checks, all passing on Node v26.8.2.
