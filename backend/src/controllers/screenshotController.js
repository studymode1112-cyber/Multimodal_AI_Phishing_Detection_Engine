import { analyzeScreenshot, HttpError } from "../services/mlBridgeService.js";
import { saveScanRecord } from "../models/ScanRecord.js";

export async function checkScreenshot(req, res, next) {
  try {
    let imagePayload = "";
    let fileName = "screenshot-upload";

    if (req.file && req.file.buffer) {
      fileName = req.file.originalname || fileName;
      const mime = req.file.mimetype || "image/png";
      imagePayload = `data:${mime};base64,${req.file.buffer.toString("base64")}`;
    } else if (typeof req.body?.image_base64 === "string" && req.body.image_base64.trim()) {
      imagePayload = req.body.image_base64.trim();
      if (typeof req.body?.file_name === "string" && req.body.file_name.trim()) {
        fileName = req.body.file_name.trim();
      }
    }

    if (!imagePayload) {
      throw new HttpError(400, "Please upload a screenshot image or provide image_base64.");
    }

    const result = await analyzeScreenshot(imagePayload);
    const saved = await saveScanRecord({
      modality: "screenshot",
      inputPreview: fileName,
      modelName: result.model_name,
      schemaType: result.schema,
      featureCount: result.feature_count,
      predictionId: result.prediction_id,
      label: result.label,
      phishingProbability: result.phishing_probability,
      legitimateProbability: result.legitimate_probability,
      riskLevel: result.risk_level,
      signals: result.signals,
      details: { summary: result.summary },
    });

    res.json({ ...result, file_name: fileName, recordId: saved._id });
  } catch (err) {
    next(err);
  }
}
