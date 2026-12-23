# Halosentry testing results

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