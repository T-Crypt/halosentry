import express from "express";
import fs from "node:fs";
import path from "node:path";
import { config } from "./config.js";
import { initDb } from "./db.js";
import { errorHandler, notFound } from "./errors.js";
import { requireAuth } from "./auth.js";
import { authRouter, usersRouter } from "./routes/auth.js";
import { auditRouter } from "./routes/audit.js";
import { dashboardRouter } from "./routes/dashboard.js";
import { networkRouter } from "./routes/network.js";
import { threatsRouter } from "./routes/threats.js";
import { vulnsRouter } from "./routes/vulns.js";
import { incidentsRouter } from "./routes/incidents.js";
import { eventsRouter } from "./routes/events.js";
import { ingestRouter } from "./routes/ingest.js";
import { forecastRouter } from "./routes/forecast.js";
import { sandboxRouter } from "./routes/sandbox.js";

const app = express();
app.disable("x-powered-by");
app.set("trust proxy", false);
app.use(express.json({ limit: "4mb" }));
// Scan uploads arrive as raw Nmap XML; the JSON parser above ignores that type.
app.use(express.text({ type: ["application/xml", "text/xml"], limit: "8mb" }));

// Basic security headers. CSP is only enforced when we serve the built client.
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  if (req.path.startsWith("/api")) {
    res.setHeader("Cache-Control", "no-store");
  }
  next();
});

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, version: "1.0.0", uptime_s: Math.round(process.uptime()) });
});

app.use("/api/auth", authRouter);

const api = express.Router();
api.use(requireAuth);
api.use("/dashboard", dashboardRouter);
api.use("/network", networkRouter);
api.use("/threats", threatsRouter);
api.use("/vulns", vulnsRouter);
api.use("/incidents", incidentsRouter);
api.use("/events", eventsRouter);
api.use("/ingest", ingestRouter);
api.use("/forecast", forecastRouter);
api.use("/sandbox", sandboxRouter);
api.use("/users", requireAuth, requireRoleAdmin, usersRouter);
api.use("/audit", requireAuth, requireRoleAdmin, auditRouter);
app.use("/api", api);

function requireRoleAdmin(req: express.Request, res: express.Response, next: express.NextFunction) {
  if (req.user?.role !== "admin") {
    res.status(403).json({ error: { code: "forbidden", message: "Requires role: admin" } });
    return;
  }
  next();
}

app.use("/api", notFound);

// Serve the built client in production mode.
const root = import.meta.dirname;
const dist = path.resolve(root, "..", "dist");
if (fs.existsSync(dist)) {
  app.use(
    express.static(dist, {
      setHeaders: (res, filePath) => {
        if (filePath.endsWith(".html")) res.setHeader("Cache-Control", "no-cache");
      },
    }),
  );
  app.get("*", (_req, res) => {
    res.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'");
    res.sendFile(path.join(dist, "index.html"));
  });
}

app.use(errorHandler);

initDb();
app.listen(config.port, () => {
  console.log(`[halosentry] API listening on http://127.0.0.1:${config.port}`);
  if (fs.existsSync(dist)) console.log(`[halosentry] serving client build from ${dist}`);
});