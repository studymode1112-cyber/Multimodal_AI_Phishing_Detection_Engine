import { Router } from "express";
import {
  checkUrl,
  checkUrlBatch,
  getAvailableUrlModels,
  getUrlModelPerformance,
} from "../controllers/urlController.js";

const router = Router();
router.post("/check", checkUrl);
router.post("/batch", checkUrlBatch);
router.get("/models", getAvailableUrlModels);
router.get("/performance", getUrlModelPerformance);

export default router;
