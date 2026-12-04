import {
  analyzeUrl,
  analyzeUrlBatch,
  getUrlPerformance,
  HttpError,
  listUrlModels,
} from "../services/mlBridgeService.js";
import { saveScanRecord } from "../models/ScanRecord.js";

export async function checkUrl(req, res, next) {
  try {
    const url = req.body?.url;
    const urlModel = req.body?.url_model ? String(req.body.url_model) : null;
    if (typeof url !== "string" || !url.trim()) {
      throw new HttpError(400, "Please enter a website URL to check.");
    }

    const result = await analyzeUrl(url, urlModel);
    const saved = await saveScanRecord({
      modality: "url",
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

export async function checkUrlBatch(req, res, next) {
  try {
    const text = req.body?.text;
    const urlModel = req.body?.url_model ? String(req.body.url_model) : null;
    if (typeof text !== "string" || !text.trim()) {
      throw new HttpError(400, "Please provide one or more URLs for batch checking.");
    }
    const result = await analyzeUrlBatch(text, urlModel);
    res.json(result);
  } catch (err) {
    next(err);
  }
}

export async function getAvailableUrlModels(_req, res, next) {
  try {
    const data = await listUrlModels();
    res.json(data);
  } catch (err) {
    next(err);
  }
}

export async function getUrlModelPerformance(_req, res, next) {
  try {
    const data = await getUrlPerformance();
    res.json(data);
  } catch (err) {
    next(err);
  }
}
