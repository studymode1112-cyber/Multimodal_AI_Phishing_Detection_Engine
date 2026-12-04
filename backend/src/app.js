import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import cors from "cors";
import express from "express";
import multer from "multer";
import apiRoutes from "./routes/index.js";
import { HttpError } from "./services/mlBridgeService.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FRONTEND_DIST_DIR = path.resolve(__dirname, "../../frontend/dist");

export function createApp() {
  const app = express();

  app.use(cors({ origin: process.env.CORS_ORIGIN || "*" }));
  app.use(express.json({ limit: "20mb" }));

  app.use("/api", apiRoutes);

  app.use("/api/*", (_req, res) => {
    res.status(404).json({ error: "API endpoint not found." });
  });

  if (fs.existsSync(path.join(FRONTEND_DIST_DIR, "index.html"))) {
    app.use(express.static(FRONTEND_DIST_DIR));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(FRONTEND_DIST_DIR, "index.html"));
    });
  } else {
    app.get("/", (_req, res) => {
      res.json({
        name: "ScamShield MERN MVC API",
        endpoints: [
          "GET /api/health",
          "POST /api/email/check",
          "POST /api/url/check",
          "POST /api/url/batch",
          "GET /api/url/models",
          "GET /api/url/performance",
          "POST /api/screenshot/check",
          "GET /api/history",
        ],
      });
    });
  }

  // eslint-disable-next-line no-unused-vars
  app.use((err, _req, res, _next) => {
    if (err instanceof HttpError) {
      res.status(err.status).json({ error: err.message });
      return;
    }
    if (err instanceof multer.MulterError) {
      res.status(400).json({ error: err.message });
      return;
    }
    if (err?.type === "entity.parse.failed") {
      res.status(400).json({ error: "Invalid JSON request body." });
      return;
    }
    const status = Number(err?.status || err?.statusCode || 500);
    res.status(status).json({ error: err?.message || "Internal server error" });
  });

  return app;
}
