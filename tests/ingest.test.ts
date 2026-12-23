import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  isPrivateIp,
  kindFromServices,
  parseJsonScan,
  parseNmapXml,
  parseScanBody,
  riskFromScan,
  severityFromCvss,
} from "../server/ingest.js";

const FIXTURE = readFileSync(new URL("./fixtures/scan-sample.xml", import.meta.url), "utf8");

test("parseNmapXml extracts hosts, addresses and status", () => {
  const payload = parseNmapXml(FIXTURE);
  assert.equal(payload.format, "nmap-xml");
  assert.equal(payload.hosts.length, 3);

  const [fin, printer, anon] = payload.hosts;
  assert.equal(fin.ip, "10.20.30.40");
  assert.equal(fin.hostname, "fin-srv-90");
  assert.equal(fin.mac, "02:aa:bb:cc:dd:01");
  assert.equal(fin.os, "Linux 5.x");
  assert.equal(fin.status, "up");

  assert.equal(printer.ip, "10.20.30.41");
  assert.equal(printer.hostname, "printer-lobby-91");
  assert.equal(printer.status, "down");

  assert.equal(anon.ip, "10.20.30.42");
  assert.equal(anon.hostname, null);
});

test("parseNmapXml keeps open services and drops closed ports", () => {
  const { hosts } = parseNmapXml(FIXTURE);
  const ports = hosts[0].services.map((s) => s.port);
  assert.deepEqual(ports, [22, 443]);
  const https = hosts[0].services[1];
  assert.equal(https.proto, "tcp");
  assert.equal(https.product, "nginx");
  assert.equal(https.version, "1.25.3");
});

test("parseNmapXml pulls CVE ids and CVSS out of vulners script tables", () => {
  const { hosts } = parseNmapXml(FIXTURE);
  const cves = hosts[0].services[1].cves;
  assert.deepEqual(cves, [
    { id: "CVE-2026-0001", cvss: 9.8 },
    { id: "CVE-2026-0002", cvss: 5.3 },
  ]);
  // Host-level scan has no CVEs of its own here; they live in the port script.
  assert.deepEqual(hosts[0].cves, []);
});

test("parseNmapXml reads traceroute hops", () => {
  const { hosts } = parseNmapXml(FIXTURE);
  assert.deepEqual(hosts[0].hops, ["10.20.30.1", "10.20.0.1"]);
});

test("parseNmapXml rejects non-scan input", () => {
  assert.throws(() => parseNmapXml("<html><body>nope</body></html>"), (err: Error) => /Not Nmap XML/.test(err.message));
  assert.throws(() => parseNmapXml("<nmaprun><host><status state=\"up\"/></host></nmaprun>"), /IPv4/);
});

test("parseJsonScan accepts the structured format with links and scored CVEs", () => {
  const payload = parseJsonScan({
    version: 1,
    scanned_at: "2026-12-23T12:00:00Z",
    source: "unit-test",
    hosts: [
      {
        ip: "10.9.8.7",
        hostname: "unit-host",
        os: "Windows 11",
        status: "up",
        services: [{ port: 445, name: "microsoft-ds", cves: [{ cve: "CVE-2020-0796", cvss: 10 }] }],
        links: [{ target_ip: "10.9.8.1", kind: "wired", suspicious: true }],
      },
    ],
  });
  assert.equal(payload.format, "json");
  assert.equal(payload.source, "unit-test");
  const host = payload.hosts[0];
  assert.equal(host.ip, "10.9.8.7");
  assert.equal(host.services[0].proto, "tcp");
  assert.deepEqual(host.services[0].cves, [{ id: "CVE-2020-0796", cvss: 10 }]);
  assert.deepEqual(host.links, [{ targetIp: "10.9.8.1", kind: "wired", suspicious: true }]);
});

test("parseJsonScan rejects bad documents", () => {
  assert.throws(() => parseJsonScan({ hosts: [] }), /no hosts/);
  assert.throws(() => parseJsonScan({ hosts: [{ ip: "10.0.0.1", status: "sideways" }] }), /host.status/);
  assert.throws(() => parseJsonScan({ version: 2, hosts: [{ ip: "10.0.0.1" }] }), /version/);
  assert.throws(() => parseJsonScan({ hosts: [{ ip: "not-an-ip" }] }), /not an address/);
});

test("parseScanBody routes XML, JSON strings and the xml wrapper", () => {
  assert.equal(parseScanBody(FIXTURE, "application/xml").format, "nmap-xml");
  assert.equal(parseScanBody(FIXTURE, "").format, "nmap-xml");
  assert.equal(parseScanBody({ xml: FIXTURE }, "application/json").format, "nmap-xml");
  assert.equal(parseScanBody(JSON.stringify({ hosts: [{ ip: "10.0.0.1" }] }), "application/json").format, "json");
  assert.throws(() => parseScanBody("garbage", "application/json"), /neither JSON nor XML/);
});

test("severityFromCvss maps to the schema enum", () => {
  assert.equal(severityFromCvss(9.8), "critical");
  assert.equal(severityFromCvss(9.0), "critical");
  assert.equal(severityFromCvss(8.9), "high");
  assert.equal(severityFromCvss(7.0), "high");
  assert.equal(severityFromCvss(6.9), "medium");
  assert.equal(severityFromCvss(4.0), "medium");
  assert.equal(severityFromCvss(3.9), "low");
  assert.equal(severityFromCvss(0.1), "low");
  // Unscored findings park at medium so an analyst triages them.
  assert.equal(severityFromCvss(0), "medium");
});

test("kindFromServices infers a plausible kind", () => {
  assert.equal(kindFromServices("Linux", [{ port: 53 }]), "dns");
  assert.equal(kindFromServices("Linux", [{ port: 3306 }]), "database");
  assert.equal(kindFromServices("Linux", [{ port: 161 }]), "switch");
  assert.equal(kindFromServices("Windows 11", []), "endpoint");
  assert.equal(kindFromServices("Ubuntu", [{ port: 22 }]), "server");
  assert.equal(kindFromServices(null, []), "workstation");
});

test("isPrivateIp covers the RFC1918 and link-local ranges", () => {
  assert.equal(isPrivateIp("10.0.0.1"), true);
  assert.equal(isPrivateIp("172.16.0.1"), true);
  assert.equal(isPrivateIp("172.31.255.255"), true);
  assert.equal(isPrivateIp("192.168.1.1"), true);
  assert.equal(isPrivateIp("169.254.1.1"), true);
  assert.equal(isPrivateIp("127.0.0.1"), true);
  assert.equal(isPrivateIp("8.8.8.8"), false);
  assert.equal(isPrivateIp("172.32.0.1"), false);
});

test("riskFromScan rises with findings and stays in bounds", () => {
  const base = riskFromScan({ criticalCves: 0, highCves: 0, mediumCves: 0, internetFacing: false, down: false });
  const worse = riskFromScan({ criticalCves: 1, highCves: 2, mediumCves: 3, internetFacing: true, down: true });
  assert.ok(worse > base);
  assert.ok(worse <= 100);
  assert.equal(
    riskFromScan({ criticalCves: 99, highCves: 99, mediumCves: 99, internetFacing: true, down: true }),
    100,
  );
});