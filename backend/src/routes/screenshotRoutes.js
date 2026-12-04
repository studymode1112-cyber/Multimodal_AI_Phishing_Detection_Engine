import { Router } from "express";
import multer from "multer";
import { checkScreenshot } from "../controllers/screenshotController.js";

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 15 * 1024 * 1024 },
});

const router = Router();
router.post("/check", upload.single("screenshot"), checkScreenshot);

export default router;
