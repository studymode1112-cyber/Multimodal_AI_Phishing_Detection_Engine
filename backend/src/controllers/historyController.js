import { getDbStatus } from "../config/db.js";
import {
  clearScanRecords,
  deleteScanRecord,
  listScanRecords,
} from "../models/ScanRecord.js";
import { getModelsHealth, HttpError } from "../services/mlBridgeService.js";

export async function getSystemHealth(_req, res, next) {
  try {
    const mlHealth = await getModelsHealth();
    res.json({
      ...mlHealth,
      database: getDbStatus(),
    });
  } catch (err) {
    next(err);
  }
}

export async function getHistory(req, res, next) {
  try {
    const modality = req.query?.modality ? String(req.query.modality).trim().toLowerCase() : null;
    if (modality && !["email", "url", "screenshot"].includes(modality)) {
      throw new HttpError(400, `Invalid history modality filter: ${modality}`);
    }
    const limit = req.query?.limit ? Number(req.query.limit) : 50;
    const records = await listScanRecords({ modality, limit });
    res.json({
      database: getDbStatus(),
      count: records.length,
      records,
    });
  } catch (err) {
    next(err);
  }
}

export async function removeHistoryItem(req, res, next) {
  try {
    const removed = await deleteScanRecord(req.params.id);
    if (!removed) {
      throw new HttpError(404, "Scan history record not found.");
    }
    res.json({ deleted: true, id: req.params.id });
  } catch (err) {
    next(err);
  }
}

export async function clearHistory(req, res, next) {
  try {
    const modality = req.query?.modality ? String(req.query.modality).trim().toLowerCase() : null;
    if (modality && !["email", "url", "screenshot"].includes(modality)) {
      throw new HttpError(400, `Invalid history modality filter: ${modality}`);
    }
    const deletedCount = await clearScanRecords(modality);
    res.json({ deletedCount });
  } catch (err) {
    next(err);
  }
}
