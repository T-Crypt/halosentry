# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Every entry below traces
to a commit or pull request in this repository's history.

## [1.0.0] - 2026-12-23

First public reference release. HaloSentry is a local-first security command center: a React
console over an Express API backed by a single SQLite file, seeded with synthetic telemetry. The
predictive and counterfactual engine is deterministic by construction, so every projection,
comparison and recommendation is reproducible from the same rows, and the verification suites
prove the invariants on a fresh clone.

### Added

- **Core application** (`75def14`, docs in `docs/ARCHITECTURE.md`): dashboard with posture gauge
  and 30-day trend, network topology with force layout and per-node likelihood, threat intel,
  vulnerability inventory, incident workflow with timeline and actions, batch scan ingestion,
  session-cookie auth with viewer/analyst/admin roles, audit log, parameterized SQL.
- **Public identity** (PR #1, `6201fcc`, `c304cf0`): HaloSentry casing across repo and UI,
  animated SVG brand header, session secret generated at runtime into a gitignored
  `.session_secret`, demo passwords renamed, screenshot script path-relative.
- **Telemetry ingestion** (PR #2, `ef29557`): Nmap XML and JSON import that upserts assets,
  network links and CVEs, recomputes posture on read, and reports every asset it creates,
  including placeholder assets created for router link targets (fixed in PR #5).
- **Predictive contagion model** (PR #3, `bf20cce`): deterministic 0-72 hour projection per
  asset over the live topology. Per-node exposure mass drives infection pressure; link weights
  carry trust and utilization; quarantine suppresses transmission. Hour 0 of every projection is
  the live posture by construction, and the reconciliation contract (gauge == forecast T+0 ==
  sandbox baseline) is asserted in unit tests and smoke. Horizon scrubbers in the topology view
  and a decay/blast-radius panel on the dashboard read the same model.
- **Counterfactual sandbox and optimizer** (PR #4, `af3577c`): scenarios fork the live graph by
  value, storing only intervention ids; runs rebuild the input from live rows and apply
  quarantine/sever/patch to a clone. Baseline vs scenario comparison charts carry end-of-horizon
  deltas and the largest single-hour blast gap. Recommendations are a sequential greedy over
  leverage, re-evaluated after each pick, under a uniform responder-capacity budget; only CVEs
  with a vendor patch are patch candidates. Commit is the only sandbox write: one transaction
  applies the interventions, opens an incident response plan with one action per intervention,
  and links the acted-on hosts. Stale intervention ids fail the commit with 409 and roll back.
- **Adversarial hardening pass** (PR #5, `4196d82`): `tests/adversarial.test.ts` probes hour
  boundaries T+0..T+72 on a ring-plus-clique graph with self-loops and parallel links, horizon
  prefix invariance (a 24h or 48h run is the exact leading slice of a 72h run), degenerate
  topologies (sever-everything pins the blast at the seed; a lone self-loop is a bounded logistic
  curve; quarantine-everything slows without freezing), intervention idempotence, and optimizer
  calibration against brute force on both prevention and delay-only fixtures. Commits now store a
  `revert_json` snapshot and `POST /api/sandbox/scenarios/:id/revert` replays it, so a committed
  sever is undoable. Delete routes were added for incidents, actions, timeline entries, users,
  assets and ingest runs. The smoke suite captures a baseline before writing, deletes exactly
  what it created, and asserts the instance matches the baseline: three consecutive runs on one
  database leave zero residue.
- **Release gate** (`scripts/verify-release.sh`): one command reproduces the full gate from a
  fresh clone of origin: `npm ci`, typecheck, unit and adversarial suites, build, boot on a free
  port with a from-zero database, and the zero-residue smoke run.

### Fixed

- Forecast T+0 summed per-junction vulnerability rows while the dashboard counted distinct rows,
  so the gauge and the projection disagreed on any database where an asset carried several
  junctions to one CVE (PR #4). The live baseline now uses the dashboard definition and the
  per-asset exposure mass stays separate for the projection.
- Ingest did not report placeholder assets it created for router link targets, hiding them from
  callers and from smoke cleanup (PR #5).
- Deleting a created remediation action left its "Remediation action added" timeline row behind
  (PR #6).
- Intervention `<select>` components overflowed the viewport at 360 px; the capacity labels
  wrapped to two lines (PR #5).
- Committed sever was irreversible by design; the revert snapshot makes it undoable (PR #5).

### Operational limitations

Honest state of the 1.0.0 artifact, detailed in `docs/ARCHITECTURE.md` §Known limitations:

1. Login rate limiting is per-process memory; multi-replica needs Redis.
2. No CSRF token; writes are JSON-only with SameSite=Lax cookies.
3. Ingestion is batch, not streaming; imported link metrics are placeholders until flow data
   supplies them.
4. SQLite single-writer: right size for a console, not for multi-node.
5. Force layout runs on the main thread; fine at 50 nodes, not at 500.
6. Expired sessions are cleaned lazily on read.
7. Audit and incident history live in the app database; a deployment would ship them to a SIEM.
8. Forecast coefficients are hand-set constants, not fitted: projections are relative risk
   ranking over a fixed horizon, not calibrated probabilities.
9. Revert restores rows, not incidents; an opened incident stays open for an analyst to resolve.

### Verification at release

- 59 unit tests (including the 7 adversarial tests), typecheck clean, production build clean.
- 134-check API smoke test, zero residue across consecutive runs.
- Clean-room gate from a fresh clone of `master` at this commit: build, suites, from-zero boot
  and smoke all green (output recorded in the GitHub release).