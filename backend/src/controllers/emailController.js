import { analyzeEmail, HttpError } from "../services/mlBridgeService.js";
import { saveScanRecord } from "../models/ScanRecord.js";

const METADATA_KEYS = [
  "daily_sent_count",
  "recipients_count",
  "attachment_size_mb",
  "attachment_ext",
  "user_age",
  "family_link_managed",
  "inactive_years",
  "is_bulk_automated",
];

export async function checkEmail(req, res, next) {
  try {
    const email = req.body?.email;
    if (typeof email !== "string" || !email.trim()) {
      throw new HttpError(400, "Please enter an email address or sender header to check.");
    }

    const rawMeta = req.body?.metadata && typeof req.body.metadata === "object" ? req.body.metadata : {};
    const metadata = {};
    for (const key of METADATA_KEYS) {
      if (key in rawMeta && rawMeta[key] !== "" && rawMeta[key] !== null && rawMeta[key] !== undefined) {
        metadata[key] = rawMeta[key];
      } else if (key in (req.body || {}) && req.body[key] !== "" && req.body[key] !== null && req.body[key] !== undefined) {
        metadata[key] = req.body[key];
      }
    }

    const result = await analyzeEmail(email, Object.keys(metadata).length > 0 ? metadata : null);
    const saved = await saveScanRecord({
      modality: "email",
      inputPreview: result.input,
      modelName: result.model_name,
      schemaType: result.schema,
      featureCount: result.feature_count,
      predictionId: result.prediction_id,
      label: result.label,
      phishingProbability: result.phishing_probability,
      legitimateProbability: result.legitimate_probability,
      riskLevel: result.risk_level,
      signals: result.signals,
      details: { features: result.features },
    });

    res.json({ ...result, recordId: saved._id });
  } catch (err) {
    next(err);
  }
}
