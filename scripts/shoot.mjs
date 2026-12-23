// UI inspection script: logs in and captures screenshots of every page.
// Optional dev tool: needs playwright-core and a chromium binary.
// Set WEB_SHOT_DIR to a directory that contains playwright-core, and
// CHROME_PATH to a chrome executable, if the defaults below do not fit.
import { createRequire } from "node:module";
import fs from "node:fs";
import path from "node:path";

const require = createRequire(
  path.join(process.env.WEB_SHOT_DIR ?? path.join(process.env.HOME ?? "/root", ".local/share/web-shot"), "shoot.cjs"),
);
const { chromium } = require("playwright-core");

const BASE = process.env.HALOSENTRY_BASE ?? "http://127.0.0.1:8090";
const OUT = path.resolve(import.meta.dirname, "..", "shots");
fs.mkdirSync(OUT, { recursive: true });

const errors = [];

async function shoot(page, name, opts = {}) {
  await page.waitForTimeout(opts.wait ?? 900);
  await page.screenshot({ path: `${OUT}/${name}.png`, fullPage: opts.full ?? false });
  console.log("shot", name);
}

const defaultChrome = path.join(process.env.HOME ?? "/root", ".cache/ms-playwright/chromium-1248/chrome-linux64/chrome");
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH ?? (fs.existsSync(defaultChrome) ? defaultChrome : undefined),
  args: ["--no-sandbox"],
});

// Desktop session
const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1.5 });
const page = await ctx.newPage();
page.on("console", (msg) => {
  if (msg.type() === "error") errors.push(`console: ${msg.text()}`);
});
page.on("pageerror", (err) => errors.push(`pageerror: ${err.message}`));

await page.goto(BASE, { waitUntil: "networkidle" });
await shoot(page, "00-login");

// login as admin
await page.fill('input[autocomplete="username"]', "admin");
await page.fill('input[autocomplete="current-password"]', "halosentry-admin");
await page.click('button[type="submit"]');
await page.waitForURL(/\/$/, { timeout: 10000 });
await page.waitForSelector("text=Security posture", { timeout: 10000 });
await shoot(page, "01-dashboard", { wait: 1600 });

await page.goto(`${BASE}/network`, { waitUntil: "networkidle" });
await page.waitForSelector("svg[role='application']", { timeout: 10000 });
await shoot(page, "02-network", { wait: 1400 });

// click a node (center-ish) to open the inspector: click ws-eng-02 label area via canvas coords is hard;
// instead click the middle of the graph and screenshot whatever opens.
await page.mouse.click(720, 420);
await shoot(page, "03-network-inspector", { wait: 900 });

await page.goto(`${BASE}/threats`, { waitUntil: "networkidle" });
await page.waitForSelector("text=Threat records", { timeout: 10000 });
await page.waitForTimeout(600);
// select first threat row
await page.click("ul li button");
await shoot(page, "04-threats", { wait: 900 });
// IOC tab
const iocTab = page.locator('[role="tab"]', { hasText: "Indicators" });
if (await iocTab.count()) {
  await iocTab.first().click();
  await shoot(page, "05-threat-iocs", { wait: 700 });
}

await page.goto(`${BASE}/vulnerabilities`, { waitUntil: "networkidle" });
await page.waitForSelector("text=CVE", { timeout: 10000 });
await shoot(page, "06-vulns", { wait: 900 });
await page.click("tbody tr");
await shoot(page, "07-vuln-drawer", { wait: 700 });
await page.keyboard.press("Escape");

await page.goto(`${BASE}/incidents`, { waitUntil: "networkidle" });
await page.waitForSelector("text=INC-", { timeout: 10000 });
await shoot(page, "08-incidents", { wait: 800 });
await page.click("ul li a");
await page.waitForSelector("text=Investigation timeline", { timeout: 10000 });
await shoot(page, "09-incident-detail", { wait: 900, full: true });

await ctx.close();

// Mobile session
const mctx = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true });
const mpage = await mctx.newPage();
await mpage.goto(BASE, { waitUntil: "networkidle" });
await mpage.fill('input[autocomplete="username"]', "viewer");
await mpage.fill('input[autocomplete="current-password"]', "halosentry-viewer");
await mpage.click('button[type="submit"]');
await mpage.waitForSelector("text=Security posture", { timeout: 10000 });
await shoot(mpage, "10-mobile-dashboard", { wait: 1400, full: true });
await mpage.goto(`${BASE}/network`, { waitUntil: "networkidle" });
await mpage.waitForSelector("svg[role='application']", { timeout: 10000 });
await shoot(mpage, "11-mobile-network", { wait: 1200 });
await mctx.close();

await browser.close();

console.log(errors.length ? `\nBROWSER ERRORS:\n${errors.join("\n")}` : "\nno browser console errors");
process.exit(errors.length ? 1 : 0);