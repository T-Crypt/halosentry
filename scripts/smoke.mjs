// HALOSENTRY API smoke test. Run against a live server: node scripts/smoke.mjs [baseUrl]
import { readFileSync } from "node:fs";
const BASE = process.argv[2] ?? "http://127.0.0.1:8090";

let pass = 0;
let fail = 0;

function check(name, cond, extra = "") {
  if (cond) {
    pass += 1;
    console.log(`  ok  ${name}`);
  } else {
    fail += 1;
    console.log(`FAIL  ${name} ${extra}`);
  }
}

class Client {
  constructor() {
    this.cookies = new Map();
  }
  cookieHeader() {
    return [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
  }
  async req(method, path, body) {
    const headers = { "Content-Type": "application/json" };
    if (this.cookies.size) headers.Cookie = this.cookieHeader();
    const res = await fetch(BASE + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    for (const sc of res.headers.getSetCookie?.() ?? []) {
      const [pair] = sc.split(";");
      const idx = pair.indexOf("=");
      this.cookies.set(pair.slice(0, idx), pair.slice(idx + 1));
    }
    let json = null;
    try {
      json = await res.json();
    } catch {
      /* 204 etc */
    }
    return { status: res.status, json };
  }
  get(p) { return this.req("GET", p); }
  post(p, b) { return this.req("POST", p, b); }
  patch(p, b) { return this.req("PATCH", p, b); }
  del(p) { return this.req("DELETE", p); }
  async postRaw(p, text, contentType) {
    const headers = { "Content-Type": contentType };
    if (this.cookies.size) headers.Cookie = this.cookieHeader();
    const res = await fetch(BASE + p, { method: "POST", headers, body: text });
    for (const sc of res.headers.getSetCookie?.() ?? []) {
      const [pair] = sc.split(";");
      const idx = pair.indexOf("=");
      this.cookies.set(pair.slice(0, idx), pair.slice(idx + 1));
    }
    let json = null;
    try {
      json = await res.json();
    } catch {
      /* non-JSON error body */
    }
    return { status: res.status, json };
  }
}

async function main() {
  console.log(`HALOSENTRY smoke test against ${BASE}\n`);

  // health
  const health = await fetch(`${BASE}/api/health`).then((r) => r.json());
  check("health returns ok", health.ok === true);

  // unauthenticated
  const anon = await new Client().get("/api/dashboard/summary");
  check("unauthenticated dashboard -> 401", anon.status === 401);

  // login as each role
  const admin = new Client();
  let r = await admin.post("/api/auth/login", { username: "admin", password: "halosentry-admin" });
  check("admin login", r.status === 200 && r.json?.user?.role === "admin", JSON.stringify(r.json));

  const analyst = new Client();
  r = await analyst.post("/api/auth/login", { username: "analyst", password: "halosentry-analyst" });
  check("analyst login", r.status === 200 && r.json?.user?.role === "analyst");

  const viewer = new Client();
  r = await viewer.post("/api/auth/login", { username: "viewer", password: "halosentry-viewer" });
  check("viewer login", r.status === 200 && r.json?.user?.role === "viewer");

  const bad = await new Client().post("/api/auth/login", { username: "admin", password: "wrong" });
  check("bad password -> 401", bad.status === 401);

  // me
  r = await analyst.get("/api/auth/me");
  check("auth/me", r.status === 200 && r.json?.user?.username === "analyst");

  // --- cleanup bookkeeping: capture the pre-run state so the end of the
  // suite can prove a smoke run leaves the instance exactly as it found it ---
  const created = { scenarios: [], incidents: [], notes: [], actions: [], users: [], assets: [], toggledAction: null };
  const baselineTopo = (await analyst.get("/api/network/topology")).json;
  const baseline = {
    scenarios: (await viewer.get("/api/sandbox/scenarios")).json?.items?.length ?? 0,
    incidents: (await admin.get("/api/incidents?limit=200")).json?.total ?? 0,
    users: (await admin.get("/api/users")).json?.users?.length ?? 0,
    runs: ((await admin.get("/api/ingest/runs")).json?.items ?? []).map((x) => x.id),
    nodeIds: (baselineTopo?.nodes ?? []).map((n) => n.id).slice().sort((a, b) => a - b),
    linkCount: (baselineTopo?.links ?? []).length,
    quarantined: (baselineTopo?.nodes ?? []).filter((n) => n.quarantined).length,
  };

  // dashboard
  r = await analyst.get("/api/dashboard/summary");
  const d = r.json;
  check("dashboard 200", r.status === 200);
  check("posture score in range", d?.posture?.score >= 0 && d?.posture?.score <= 100, String(d?.posture?.score));
  check("posture factors present", Array.isArray(d?.posture?.factors) && d.posture.factors.length === 4);
  check("timeline has 48 buckets", d?.timeline?.length === 48);
  check("trends has 90 days", d?.trends?.length === 90);
  check("risk distribution 4 bands", d?.risk_distribution?.length === 4);
  check("recent events present", d?.recent_events?.length > 0);
  check("top threats present", d?.top_threats?.length > 0);
  check("kpi series present", Array.isArray(d?.kpis?.active_threats_series) && d.kpis.active_threats_series.length === 14);

  // network
  r = await analyst.get("/api/network/topology");
  const topo = r.json;
  check("topology 200", r.status === 200);
  check("topology nodes >= 40", topo?.nodes?.length >= 40, String(topo?.nodes?.length));
  check("topology links >= 50", topo?.links?.length >= 50, String(topo?.links?.length));
  check("some node threat-flagged", topo?.nodes?.some((n) => n.threat.level !== "none"));
  check("suspicious link exists", topo?.links?.some((l) => l.suspicious));
  const wsEng02 = topo?.nodes?.find((n) => n.hostname === "ws-eng-02");
  check("ws-eng-02 exists", Boolean(wsEng02));

  r = await analyst.get(`/api/network/nodes/${wsEng02.id}`);
  check("node detail 200", r.status === 200);
  check("node detail has connections", r.json?.connections?.length > 0);
  check("node detail threat label", Boolean(r.json?.node?.threat?.label));

  r = await analyst.get("/api/network/nodes/999999");
  check("unknown node -> 404", r.status === 404);

  r = await analyst.get("/api/network/surface");
  check("surface 200 with services", r.status === 200 && r.json?.exposed_service_count > 0);

  // threats
  r = await analyst.get("/api/threats?limit=5");
  check("threats list 200", r.status === 200 && r.json?.items?.length === 5 && r.json?.total >= 10);
  r = await analyst.get("/api/threats?q=mirage");
  check("threat search works", r.status === 200 && r.json?.items?.length > 0);
  r = await analyst.get("/api/threats?severity=nonexistent");
  check("bad severity -> 400", r.status === 400);
  r = await analyst.get("/api/threats?limit=1");
  const tid = r.json.items[0].id;
  r = await analyst.get(`/api/threats/${tid}`);
  check("threat detail 200", r.status === 200);
  check("threat detail has techniques", r.json?.mitre_techniques?.length > 0);
  check("threat detail has indicators", Array.isArray(r.json?.indicators));
  check("threat detail has 30d activity", r.json?.activity?.length === 30);
  r = await analyst.get("/api/threats/actors");
  check("actors list", r.status === 200 && r.json?.actors?.length === 5);
  r = await analyst.get("/api/threats/actors/1");
  check("actor detail", r.status === 200 && r.json?.threats?.length > 0);

  // vulns
  r = await analyst.get("/api/vulns?limit=5");
  check("vulns list 200", r.status === 200 && r.json?.items?.length === 5);
  r = await analyst.get("/api/vulns/summary");
  check("vuln summary", r.status === 200 && r.json?.total >= 30 && r.json?.open_by_severity?.critical >= 0);
  r = await analyst.get("/api/vulns?limit=1");
  const vulnId = r.json.items[0].id;
  r = await analyst.get(`/api/vulns/${vulnId}`);
  const vulnOriginalStatus = r.json?.status;
  check("vuln detail with assets", r.status === 200 && Array.isArray(r.json?.affected_assets));

  // RBAC on vuln patch
  r = await viewer.patch(`/api/vulns/${vulnId}`, { status: "open" });
  check("viewer vuln patch -> 403", r.status === 403);
  r = await analyst.patch(`/api/vulns/${vulnId}`, { status: "in_progress" });
  check("analyst vuln patch -> 200", r.status === 200 && r.json?.status === "in_progress");
  r = await analyst.patch(`/api/vulns/${vulnId}`, { status: "bogus" });
  check("bad vuln status -> 400", r.status === 400);

  // incidents
  r = await analyst.get("/api/incidents?limit=5");
  check("incidents list 200", r.status === 200 && r.json?.items?.length > 0);
  // Pick an incident that actually carries assets: a committed sandbox plan
  // creates incidents without them and may sort first.
  let incId = r.json.items[0].id;
  for (const item of r.json.items.slice(0, 5)) {
    const probe = await analyst.get(`/api/incidents/${item.id}`);
    if ((probe.json?.assets?.length ?? 0) > 0) {
      incId = item.id;
      break;
    }
  }
  r = await analyst.get(`/api/incidents/${incId}`);
  check("incident detail 200", r.status === 200);
  check("incident timeline present", r.json?.timeline?.length > 0);
  check("incident evidence present", Array.isArray(r.json?.evidence));
  check("incident actions present", Array.isArray(r.json?.actions));
  check("incident assets present", r.json?.assets?.length > 0);
  const incOriginalStatus = r.json?.status;

  r = await viewer.post(`/api/incidents/${incId}/notes`, { body: "viewer note" });
  check("viewer note -> 403", r.status === 403);
  r = await analyst.post(`/api/incidents/${incId}/notes`, { body: "Smoke test note: verified beacon isolation." });
  check("analyst note -> 201", r.status === 201);
  created.notes.push({ incident: incId, id: r.json?.id });
  check("note returns real id", typeof r.json?.id === "number" && r.json.id > 0, JSON.stringify(r.json?.id));
  r = await analyst.post(`/api/incidents/${incId}/notes`, { body: "" });
  check("empty note -> 400", r.status === 400);

  r = await analyst.patch(`/api/incidents/${incId}`, { status: "investigating" });
  check("analyst status change -> 200", r.status === 200);
  r = await analyst.get(`/api/incidents/${incId}`);
  const noteAdded = r.json.timeline.some((t) => t.kind === "note" && t.summary.includes("Smoke test note"));
  check("note appears in timeline", noteAdded);

  // actions toggle
  if (r.json.actions.length > 0) {
    const a = r.json.actions[0];
    created.toggledAction = { incident: incId, id: a.id, done: a.done };
    r = await analyst.patch(`/api/incidents/${incId}/actions/${a.id}`, { done: !a.done });
    check("action toggle -> 200", r.status === 200 && r.json?.done === !a.done);
  }
  r = await analyst.post(`/api/incidents/${incId}/actions`, { description: "Smoke test remediation step" });
  check("action create -> 201 with id", r.status === 201 && r.json?.id > 0, JSON.stringify(r.json?.id));
  created.actions.push({ incident: incId, id: r.json?.id });

  // pagination
  r = await analyst.get("/api/vulns?limit=5&offset=0");
  const firstPage = r.json.items.map((v) => v.id);
  r = await analyst.get("/api/vulns?limit=5&offset=5");
  const secondPage = r.json.items.map((v) => v.id);
  check("pagination offset changes page", secondPage.length > 0 && secondPage[0] !== firstPage[0]);
  check("pagination keeps total", r.json.total >= 30);

  // events
  r = await analyst.get("/api/events?limit=10");
  check("events list", r.status === 200 && r.json?.items?.length === 10);
  r = await analyst.get("/api/events?severity=critical&limit=5");
  check("events severity filter", r.status === 200 && r.json.items.every((e) => e.severity === "critical"));

  // users (admin only)
  r = await viewer.get("/api/users");
  check("viewer users -> 403", r.status === 403);
  r = await admin.get("/api/users");
  check("admin users list", r.status === 200 && Array.isArray(r.json?.users) && r.json.users.length >= 3);
  const newUser = `smoke.${Date.now().toString(36)}`;
  r = await admin.post("/api/users", { username: newUser, display_name: "Smoke Tester", password: "smoke-password-1", role: "viewer" });
  check("admin create user -> 201", r.status === 201, JSON.stringify(r.json));
  created.users.push(r.json?.id);
  r = await admin.post("/api/users", { username: newUser, display_name: "Dup", password: "smoke-password-1", role: "viewer" });
  check("duplicate user -> 409", r.status === 409);

  // audit log (after writes above so entries exist)
  r = await viewer.get("/api/audit?limit=5");
  check("viewer audit -> 403", r.status === 403);
  r = await admin.get("/api/audit?limit=50");
  check("admin audit list", r.status === 200 && r.json?.items?.length > 0);
  const auditActions = new Set((r.json?.items ?? []).map((a) => a.action));
  check("audit records vuln status change", auditActions.has("vuln_status"));
  check("audit records user creation", auditActions.has("user_create"));
  check("audit records login", auditActions.has("login"));

  // --- scan ingestion ---
  const fixture = readFileSync(new URL("../tests/fixtures/scan-sample.xml", import.meta.url), "utf8");
  const incidentsBefore = (await admin.get("/api/incidents")).json?.total;

  r = await admin.postRaw("/api/ingest/scan?source=smoke-fixture", fixture, "application/xml");
  check("ingest xml accepted", r.status === 201 && r.json?.run?.status === "ok", JSON.stringify(r.json));
  for (const a of r.json?.new_assets ?? []) created.assets.push(a.id);
  check(
    "ingest saw 3 fixture hosts",
    r.json?.run?.hosts_total === 3 && (r.json?.run?.hosts_new ?? 0) + (r.json?.run?.hosts_updated ?? 0) === 3,
  );
  check("ingest saw fixture CVEs", (r.json?.run?.cves_seen ?? 0) >= 2);

  const topo2 = await admin.get("/api/network/topology");
  const nodes2 = topo2.json?.nodes ?? [];
  const fin = nodes2.find((n) => n.hostname === "fin-srv-90");
  const gw = nodes2.find((n) => n.ip === "10.20.30.1");
  check("imported host visible in topology", Boolean(fin));
  check("traceroute hop became an asset", Boolean(gw));
  check(
    "imported link present",
    Boolean(
      fin &&
        gw &&
        (topo2.json?.links ?? []).some(
          (l) => (l.source === fin.id && l.target === gw.id) || (l.source === gw.id && l.target === fin.id),
        ),
    ),
  );

  r = await admin.get("/api/vulns?q=CVE-2026-0001");
  check("imported CVE listed", r.status === 200 && r.json?.items?.some((v) => v.cve === "CVE-2026-0001") === true);

  const incidentsAfter = (await admin.get("/api/incidents")).json?.total;
  check("incident history preserved across ingest", incidentsBefore === incidentsAfter && incidentsBefore > 0);

  r = await admin.postRaw("/api/ingest/scan", fixture, "application/xml");
  check(
    "re-ingest updates, never duplicates hosts",
    r.status === 201 && (r.json?.run?.hosts_new ?? 1) === 0 && (r.json?.run?.hosts_updated ?? 0) === 3,
  );

  r = await viewer.postRaw("/api/ingest/scan", fixture, "application/xml");
  check("viewer ingest -> 403", r.status === 403);

  r = await admin.postRaw("/api/ingest/scan", "<html><body>nope</body></html>", "application/xml");
  check("bad xml -> 400", r.status === 400);

  r = await admin.post("/api/ingest/scan", {
    source: "smoke-json",
    hosts: [
      {
        ip: "10.20.30.60",
        hostname: "api-gw-99",
        os: "Linux",
        services: [{ port: 443, name: "https" }],
        links: [{ target_ip: "10.20.30.1", kind: "wired", suspicious: true }],
      },
    ],
  });
  check("json ingest accepted", r.status === 201 && r.json?.run?.status === "ok" && r.json?.run?.hosts_total === 1);
  for (const a of r.json?.new_assets ?? []) created.assets.push(a.id);

  r = await admin.get("/api/ingest/runs");
  check("ingest runs listed", r.status === 200 && (r.json?.items?.length ?? 0) >= 4);

  // --- contagion forecast ---
  const stripGen = (o) => {
    const { generated_at, ...rest } = o ?? {};
    return rest;
  };
  r = await viewer.get("/api/forecast");
  check("viewer can read forecast", r.status === 200 && Array.isArray(r.json?.steps));
  const fc = r.json;
  check("forecast grid is 73 hourly steps", fc?.steps?.length === 73);
  check("forecast probabilities bounded", (fc?.nodes ?? []).every((n) => n.series.every((p) => p >= 0 && p <= 1)));
  check("forecast posture bounded", (fc?.steps ?? []).every((s) => s.posture >= 0 && s.posture <= 100));
  check(
    "forecast blast radius monotone",
    (fc?.steps ?? []).every((s, i, arr) => i === 0 || s.expected_compromised >= arr[i - 1].expected_compromised),
  );
  check(
    "forecast posture non-increasing",
    (fc?.steps ?? []).length > 1 && fc.steps[72].posture <= fc.steps[0].posture,
  );
  const fcAgain = await viewer.get("/api/forecast");
  check("forecast deterministic across calls", JSON.stringify(stripGen(fc)) === JSON.stringify(stripGen(fcAgain.json)));
  const fc24 = await viewer.get("/api/forecast?hours=24");
  check("forecast honors hours param", fc24.json?.steps?.length === 25);

  // --- counterfactual sandbox ---
  r = await viewer.get("/api/sandbox/scenarios");
  check("viewer can list scenarios", r.status === 200 && Array.isArray(r.json?.items));
  r = await viewer.post("/api/sandbox/scenarios", { name: "viewer write", interventions: {} });
  check("viewer cannot create scenarios -> 403", r.status === 403);

  const topoNow = await analyst.get("/api/network/topology");
  const seedNode = (topoNow.json?.nodes ?? [])[0];
  check("topology exposes quarantined flag", typeof seedNode?.quarantined === "boolean");

  r = await analyst.post("/api/sandbox/scenarios", {
    name: "smoke quarantine",
    interventions: { quarantine: [seedNode.id], sever: [], patch: [] },
  });
  check("analyst creates scenario -> 201", r.status === 201 && r.json?.id > 0);
  const scenId = r.json?.id;
  created.scenarios.push(scenId);

  r = await analyst.post("/api/sandbox/run", { interventions: { quarantine: [seedNode.id] }, hours: 72 });
  const run1 = r.json;
  check("sandbox run returns both curves", r.status === 200 && run1?.baseline_steps?.length === 73 && run1?.scenario_steps?.length === 73);
  check(
    "sandbox T+0 reconciles with live gauge",
    run1?.baseline_steps?.[0]?.posture === run1?.baseline?.posture,
  );
  const dash = await analyst.get("/api/dashboard/summary");
  check(
    "forecast T+0 equals dashboard posture",
    fc.steps[0].posture === dash.json?.posture?.score,
  );
  check(
    "quarantining the seed shrinks the blast",
    run1?.delta?.expected_at_end <= 0 &&
      run1.scenario_steps[72].expected_compromised <= run1.baseline_steps[72].expected_compromised,
  );

  r = await viewer.get("/api/sandbox/recommendations?budget=2&k=2");
  check(
    "recommendations respect budget and k",
    r.status === 200 && (r.json?.items?.length ?? 99) <= 2 && (r.json?.items ?? []).every((it, i) => it.rank === i + 1),
  );

  r = await analyst.post(`/api/sandbox/scenarios/${scenId}/commit`);
  check("analyst commits scenario -> 201", r.status === 201 && r.json?.incident_id > 0);
  const incidentId = r.json?.incident_id;
  created.incidents.push(incidentId);
  r = await analyst.post(`/api/sandbox/scenarios/${scenId}/commit`);
  check("second commit -> 409", r.status === 409);

  const topoAfter = await analyst.get("/api/network/topology");
  check(
    "commit quarantines the live asset",
    (topoAfter.json?.nodes ?? []).find((n) => n.id === seedNode.id)?.quarantined === true,
  );
  const inc = await analyst.get(`/api/incidents/${incidentId}`);
  check(
    "committed plan carries an incident with actions",
    inc.status === 200 && (inc.json?.actions?.length ?? 0) >= 1 && (inc.json?.timeline?.length ?? 0) >= 1,
  );

  r = await analyst.post("/api/sandbox/scenarios", { name: "viewer commit attempt", interventions: {} });
  const scen2 = r.json?.id;
  created.scenarios.push(scen2);
  r = await viewer.post(`/api/sandbox/scenarios/${scen2}/commit`);
  check("viewer cannot commit -> 403", r.status === 403);

  // horizon prefix invariance over HTTP: the 24h run is the first 25 points
  check(
    "forecast prefix invariance over HTTP",
    JSON.stringify(fc24.json?.steps ?? []) === JSON.stringify((fc?.steps ?? []).slice(0, 25)),
  );

  // concurrent edits: two analysts PATCH one scenario, then race the commits
  r = await analyst.post("/api/sandbox/scenarios", { name: "concurrent edit", interventions: {} });
  check("concurrency scenario created", r.status === 201);
  const concId = r.json?.id;
  created.scenarios.push(concId);
  // Live topology, not the baseline: earlier commits in this run already
  // changed which nodes are quarantined.
  const liveTopo = (await analyst.get("/api/network/topology")).json;
  const concTarget = (liveTopo?.nodes ?? [])[0]?.id;
  const [pa, pb] = await Promise.all([
    analyst.patch(`/api/sandbox/scenarios/${concId}`, { interventions: { quarantine: [concTarget], sever: [], patch: [] } }),
    analyst.patch(`/api/sandbox/scenarios/${concId}`, { interventions: { quarantine: [concTarget + 1], sever: [], patch: [] } }),
  ]);
  check("concurrent patches both 200", pa.status === 200 && pb.status === 200);
  const concState = (await analyst.get("/api/sandbox/scenarios")).json?.items?.find((x) => x.id === concId);
  check(
    "concurrent edits resolve to a single winner",
    (concState?.interventions?.quarantine ?? []).length === 1 &&
      [concTarget, concTarget + 1].includes(concState?.interventions?.quarantine?.[0]),
  );
  const [c1, c2] = await Promise.all([
    analyst.post(`/api/sandbox/scenarios/${concId}/commit`),
    analyst.post(`/api/sandbox/scenarios/${concId}/commit`),
  ]);
  const commitStatuses = [c1.status, c2.status].sort();
  check("commit race yields one 201 and one 409", commitStatuses[0] === 201 && commitStatuses[1] === 409, commitStatuses.join(","));
  const concIncident = c1.status === 201 ? c1.json?.incident_id : c2.json?.incident_id;
  created.incidents.push(concIncident);
  const concInc = await analyst.get(`/api/incidents/${concIncident}`);
  const quarantineActions = (concInc.json?.actions ?? []).filter((a) => a.description.startsWith("Quarantine host"));
  check("committed plan records exactly the winning edit", quarantineActions.length === 1);

  // destructive commit reversibility: sever + quarantine + patch, then revert
  const openVulnList = (await analyst.get("/api/vulns?status=open&limit=50")).json?.items ?? [];
  const patchTarget = openVulnList.find((v) => v.patch_available)?.id;
  // Re-read topology after the concurrency commit: the race may have
  // quarantined exactly the node the drill is about to pick.
  const topoPreRevert = (await analyst.get("/api/network/topology")).json;
  const severTarget = (topoPreRevert?.links ?? [])[0]?.id;
  const quarantineTarget = (topoPreRevert?.nodes ?? []).find((n) => !n.quarantined)?.id;
  r = await analyst.post("/api/sandbox/scenarios", {
    name: "revert drill",
    interventions: { quarantine: [quarantineTarget], sever: [severTarget], patch: [patchTarget] },
  });
  check("revert drill scenario created", r.status === 201);
  const revertId = r.json?.id;
  const vulnBefore = (await analyst.get(`/api/vulns/${patchTarget}`)).json?.status;
  r = await analyst.post(`/api/sandbox/scenarios/${revertId}/commit`);
  check("revert drill committed", r.status === 201);
  created.incidents.push(r.json?.incident_id);
  const topoMid = (await analyst.get("/api/network/topology")).json;
  check("commit removed the live link", !(topoMid?.links ?? []).some((l) => l.id === severTarget));
  check("commit quarantined the live asset", (topoMid?.nodes ?? []).find((n) => n.id === quarantineTarget)?.quarantined === true);
  check("commit patched the live vuln", (await analyst.get(`/api/vulns/${patchTarget}`)).json?.status === "patched");
  r = await analyst.post(`/api/sandbox/scenarios/${revertId}/revert`);
  check("revert restores live state", r.status === 200 && r.json?.status === "reverted");
  const topoReverted = (await analyst.get("/api/network/topology")).json;
  check("revert brought the link back", (topoReverted?.links ?? []).some((l) => l.id === severTarget));
  check("revert cleared the quarantine", (topoReverted?.nodes ?? []).find((n) => n.id === quarantineTarget)?.quarantined === false);
  check("revert reopened the vuln", (await analyst.get(`/api/vulns/${patchTarget}`)).json?.status === vulnBefore);
  r = await analyst.post(`/api/sandbox/scenarios/${revertId}/revert`);
  check("second revert -> 409", r.status === 409);
  r = await analyst.del(`/api/sandbox/scenarios/${revertId}`);
  check("reverted scenario deletable", r.status === 204);
  created.scenarios = created.scenarios.filter((id) => id !== revertId);

  // --- cleanup: leave the instance exactly as the baseline captured it ---
  for (const id of created.scenarios) {
    const row = (await analyst.get("/api/sandbox/scenarios")).json?.items?.find((x) => x.id === id);
    if (row?.status === "committed") await analyst.post(`/api/sandbox/scenarios/${id}/revert`);
    await analyst.del(`/api/sandbox/scenarios/${id}`);
  }
  for (const id of created.incidents) await analyst.del(`/api/incidents/${id}`);
  for (const n of created.notes) await analyst.del(`/api/incidents/${n.incident}/timeline/${n.id}`);
  for (const a of created.actions) await analyst.del(`/api/incidents/${a.incident}/actions/${a.id}`);
  if (created.toggledAction) {
    await analyst.patch(`/api/incidents/${created.toggledAction.incident}/actions/${created.toggledAction.id}`, {
      done: created.toggledAction.done,
    });
  }
  await analyst.patch(`/api/incidents/${incId}`, { status: incOriginalStatus });
  await analyst.patch(`/api/vulns/${vulnId}`, { status: vulnOriginalStatus });
  for (const id of created.users) await admin.del(`/api/users/${id}`);
  for (const id of created.assets) await admin.del(`/api/network/assets/${id}`);
  for (const run of (await admin.get("/api/ingest/runs")).json?.items ?? []) {
    if (!baseline.runs.includes(run.id)) await admin.del(`/api/ingest/runs/${run.id}`);
  }

  // residue proof: the instance matches the pre-run baseline
  check(
    "cleanup: scenarios back to baseline",
    ((await viewer.get("/api/sandbox/scenarios")).json?.items?.length ?? 0) === baseline.scenarios,
  );
  check(
    "cleanup: incidents back to baseline",
    ((await admin.get("/api/incidents?limit=200")).json?.total ?? 0) === baseline.incidents,
  );
  check("cleanup: users back to baseline", ((await admin.get("/api/users")).json?.users?.length ?? 0) === baseline.users);
  const endTopo = (await analyst.get("/api/network/topology")).json;
  check(
    "cleanup: node ids back to baseline",
    JSON.stringify((endTopo?.nodes ?? []).map((n) => n.id).slice().sort((a, b) => a - b)) === JSON.stringify(baseline.nodeIds),
  );
  check("cleanup: link count back to baseline", (endTopo?.links ?? []).length === baseline.linkCount);
  check(
    "cleanup: no quarantined assets left",
    (endTopo?.nodes ?? []).filter((n) => n.quarantined).length === baseline.quarantined,
  );
  check(
    "cleanup: ingest runs back to baseline",
    ((await admin.get("/api/ingest/runs")).json?.items ?? []).every((run) => baseline.runs.includes(run.id)),
  );
  const endInc = (await analyst.get(`/api/incidents/${incId}`)).json;
  check(
    "cleanup: incident status restored",
    endInc?.status === incOriginalStatus,
  );
  check(
    "cleanup: no smoke-written timeline entries left",
    !(endInc?.timeline ?? []).some((t) => t.summary.includes("Smoke test")),
  );
  check("cleanup: vuln status restored", (await analyst.get(`/api/vulns/${vulnId}`)).json?.status === vulnOriginalStatus);

  // logout
  r = await analyst.post("/api/auth/logout");
  check("logout -> 204", r.status === 204);
  r = await analyst.get("/api/auth/me");
  check("session cleared after logout", r.status === 401);

  // static client served
  const page = await fetch(`${BASE}/`);
  const html = await page.text();
  check("client index served", page.status === 200 && html.includes("HaloSentry"));

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail > 0 ? 1 : 0);
}

main().catch((err) => {
  console.error("smoke crashed:", err);
  process.exit(1);
});