import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import mongoose from "mongoose";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_FALLBACK_PATH = path.resolve(__dirname, "../../data/scan_history.json");

const scanRecordSchema = new mongoose.Schema(
  {
    modality: {
      type: String,
      enum: ["email", "url", "screenshot"],
      required: true,
      index: true,
    },
    inputPreview: { type: String, required: true },
    modelName: { type: String, required: true },
    schemaType: { type: String, required: true },
    featureCount: { type: Number, required: true },
    predictionId: { type: Number, required: true },
    label: {
      type: String,
      enum: ["Legitimate", "Phishing"],
      required: true,
    },
    phishingProbability: { type: Number, required: true },
    legitimateProbability: { type: Number, required: true },
    riskLevel: { type: String, required: true },
    signals: { type: [String], default: [] },
    details: { type: mongoose.Schema.Types.Mixed, default: {} },
  },
  { timestamps: true }
);

export const ScanRecord =
  mongoose.models.ScanRecord || mongoose.model("ScanRecord", scanRecordSchema);

let activeFallbackFile = DEFAULT_FALLBACK_PATH;

export function setFallbackStorePath(filePath) {
  activeFallbackFile = filePath || DEFAULT_FALLBACK_PATH;
}

async function readFallbackStore() {
  try {
    const raw = await fs.readFile(activeFallbackFile, "utf-8");
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

async function writeFallbackStore(records) {
  await fs.mkdir(path.dirname(activeFallbackFile), { recursive: true });
  await fs.writeFile(activeFallbackFile, JSON.stringify(records, null, 2), "utf-8");
}

function isMongoReady() {
  return mongoose.connection.readyState === 1;
}

export async function saveScanRecord(record) {
  const payload = {
    modality: record.modality,
    inputPreview: String(record.inputPreview || "").slice(0, 240),
    modelName: record.modelName,
    schemaType: record.schemaType,
    featureCount: Number(record.featureCount || 0),
    predictionId: Number(record.predictionId),
    label: record.label,
    phishingProbability: Number(record.phishingProbability),
    legitimateProbability: Number(record.legitimateProbability),
    riskLevel: record.riskLevel,
    signals: Array.isArray(record.signals) ? record.signals : [],
    details: record.details || {},
  };

  if (isMongoReady()) {
    const doc = await ScanRecord.create(payload);
    return doc.toObject();
  }

  const fallbackDoc = {
    _id: crypto.randomUUID(),
    ...payload,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
  const existing = await readFallbackStore();
  const next = [fallbackDoc, ...existing].slice(0, 200);
  await writeFallbackStore(next);
  return fallbackDoc;
}

export async function listScanRecords({ modality = null, limit = 50 } = {}) {
  const safeLimit = Math.min(Math.max(Number(limit) || 50, 1), 200);
  const filter = {};
  if (modality && ["email", "url", "screenshot"].includes(modality)) {
    filter.modality = modality;
  }

  if (isMongoReady()) {
    return ScanRecord.find(filter).sort({ createdAt: -1 }).limit(safeLimit).lean();
  }

  const all = await readFallbackStore();
  const filtered = filter.modality ? all.filter((item) => item.modality === filter.modality) : all;
  return filtered.slice(0, safeLimit);
}

export async function deleteScanRecord(id) {
  if (!id) return false;
  if (isMongoReady()) {
    if (!mongoose.Types.ObjectId.isValid(id)) return false;
    const deleted = await ScanRecord.findByIdAndDelete(id);
    return Boolean(deleted);
  }
  const all = await readFallbackStore();
  const next = all.filter((item) => String(item._id) !== String(id));
  if (next.length === all.length) return false;
  await writeFallbackStore(next);
  return true;
}

export async function clearScanRecords(modality = null) {
  const validModality = modality && ["email", "url", "screenshot"].includes(modality) ? modality : null;
  if (isMongoReady()) {
    const filter = validModality ? { modality: validModality } : {};
    const res = await ScanRecord.deleteMany(filter);
    return res.deletedCount || 0;
  }
  const all = await readFallbackStore();
  if (!validModality) {
    await writeFallbackStore([]);
    return all.length;
  }
  const remaining = all.filter((item) => item.modality !== validModality);
  const removed = all.length - remaining.length;
  await writeFallbackStore(remaining);
  return removed;
}
