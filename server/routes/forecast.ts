import { Router } from "express";
import { getDb } from "../db.js";
import { ah } from "../errors.js";
import { requireRole } from "../auth.js";
import { HORIZON_DEFAULT_HOURS, HORIZON_MAX_HOURS, simulateContagion } from "../forecast.js";
import { loadForecastInput } from "../forecastInput.js";

export const forecastRouter = Router();

forecastRouter.get(
  "/",
  requireRole("viewer", "analyst", "admin"),
  ah(async (req, res) => {
    const rawHours = Number(req.query.hours ?? HORIZON_DEFAULT_HOURS);
    const horizonHours = Number.isFinite(rawHours)
      ? Math.min(HORIZON_MAX_HOURS, Math.max(1, Math.floor(rawHours)))
      : HORIZON_DEFAULT_HOURS;

    // The same loader the sandbox uses, so a scenario always compares against
    // the graph the dashboard and topology project.
    const { input } = loadForecastInput(getDb(), horizonHours);
    res.json(simulateContagion(input));
  }),
);