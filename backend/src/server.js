import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import { createApp } from "./app.js";
import { connectDatabase, disconnectDatabase } from "./config/db.js";
import { getModelsHealth, shutdownMlWorker } from "./services/mlBridgeService.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
for (const envPath of [
  path.resolve(__dirname, "../.env"),
  path.resolve(__dirname, "../../.env"),
]) {
  if (fs.existsSync(envPath)) {
    dotenv.config({ path: envPath });
  }
}

const PORT = Number(process.env.PORT || 5050);
const HOST = process.env.HOST || (process.env.PORT ? "0.0.0.0" : "127.0.0.1");

async function start() {
  await connectDatabase(process.env.MONGO_URI);
  try {
    const health = await getModelsHealth();
    console.log(
      "[ml] Independent models ready:",
      Object.entries(health.models || {})
        .map(([k, v]) => `${k}=${v.file_name || "missing"}`)
        .join(", ")
    );
  } catch (err) {
    console.error("[ml] Worker warmup warning:", err.message);
  }

  const app = createApp();
  const server = app.listen(PORT, HOST, () => {
    console.log(`[server] Express MVC API listening at http://${HOST}:${PORT}`);
  });

  const gracefulShutdown = async () => {
    server.close();
    await shutdownMlWorker();
    await disconnectDatabase();
    process.exit(0);
  };

  process.on("SIGINT", gracefulShutdown);
  process.on("SIGTERM", gracefulShutdown);
}

start();
