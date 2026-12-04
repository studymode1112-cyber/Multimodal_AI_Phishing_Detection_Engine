import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "../../..");

export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function resolvePythonExecutable() {
  if (process.env.PYTHON_BIN) {
    return process.env.PYTHON_BIN;
  }
  const winVenv = path.join(PROJECT_ROOT, ".venv", "Scripts", "python.exe");
  if (fs.existsSync(winVenv)) return winVenv;
  const posixVenv = path.join(PROJECT_ROOT, ".venv", "bin", "python");
  if (fs.existsSync(posixVenv)) return posixVenv;
  return process.platform === "win32" ? "python" : "python3";
}

class PythonMlWorker {
  constructor() {
    this.child = null;
    this.rl = null;
    this.pending = new Map();
    this.nextId = 1;
    this.stderrChunks = [];
  }

  _ensureStarted() {
    if (this.child && !this.child.killed && this.child.exitCode === null) {
      return;
    }

    const pythonBin = resolvePythonExecutable();
    const workerScript = path.join(PROJECT_ROOT, "src", "ml_worker.py");
    this.stderrChunks = [];
    this.child = spawn(pythonBin, [workerScript], {
      cwd: PROJECT_ROOT,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });

    this.rl = readline.createInterface({ input: this.child.stdout });
    this.rl.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      let msg;
      try {
        msg = JSON.parse(trimmed);
      } catch (err) {
        return;
      }
      const entry = this.pending.get(msg.id);
      if (!entry) return;
      this.pending.delete(msg.id);
      clearTimeout(entry.timer);
      if (msg.ok) {
        entry.resolve(msg.data);
      } else {
        entry.reject(new HttpError(msg.status || 500, msg.error || "ML worker error"));
      }
    });

    this.child.stderr.on("data", (chunk) => {
      this.stderrChunks.push(chunk.toString("utf-8"));
      if (this.stderrChunks.length > 20) this.stderrChunks.shift();
    });

    this.child.on("exit", (code) => {
      const detail = this.stderrChunks.join("").trim();
      for (const [, entry] of this.pending.entries()) {
        clearTimeout(entry.timer);
        entry.reject(
          new HttpError(500, `Python ML worker exited unexpectedly (code ${code}): ${detail}`)
        );
      }
      this.pending.clear();
      this.child = null;
      if (this.rl) {
        this.rl.close();
        this.rl = null;
      }
    });
  }

  call(payload, timeoutMs = 45000) {
    this._ensureStarted();
    const id = this.nextId++;
    const message = JSON.stringify({ id, ...payload }) + "\n";

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new HttpError(504, "Python ML worker timed out."));
      }, timeoutMs);

      this.pending.set(id, { resolve, reject, timer });
      this.child.stdin.write(message, "utf-8", (err) => {
        if (err) {
          this.pending.delete(id);
          clearTimeout(timer);
          reject(new HttpError(500, `Failed to communicate with Python ML worker: ${err.message}`));
        }
      });
    });
  }

  async shutdown() {
    if (this.rl) {
      this.rl.close();
      this.rl = null;
    }
    if (this.child && this.child.exitCode === null) {
      this.child.kill();
      this.child = null;
    }
    for (const [, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
    }
    this.pending.clear();
  }
}

const worker = new PythonMlWorker();

export async function getModelsHealth() {
  return worker.call({ action: "health" });
}

export async function analyzeEmail(email, metadata = null) {
  return worker.call({
    action: "email",
    email: String(email || ""),
    metadata: metadata && typeof metadata === "object" ? metadata : undefined,
  });
}

export async function analyzeUrl(url, urlModel = null) {
  return worker.call({
    action: "url",
    url: String(url || ""),
    url_model: urlModel || undefined,
  });
}

export async function analyzeUrlBatch(text, urlModel = null) {
  return worker.call({
    action: "url_batch",
    text: String(text || ""),
    url_model: urlModel || undefined,
  });
}

export async function listUrlModels() {
  return worker.call({ action: "url_models" });
}

export async function getUrlPerformance() {
  return worker.call({ action: "url_performance" });
}

export async function analyzeScreenshot(imageBase64) {
  return worker.call({
    action: "screenshot",
    image_base64: String(imageBase64 || ""),
  });
}

export async function shutdownMlWorker() {
  return worker.shutdown();
}
