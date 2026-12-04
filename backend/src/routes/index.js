import { Router } from "express";
import { getSystemHealth } from "../controllers/historyController.js";
import emailRoutes from "./emailRoutes.js";
import historyRoutes from "./historyRoutes.js";
import screenshotRoutes from "./screenshotRoutes.js";
import urlRoutes from "./urlRoutes.js";

const router = Router();

router.get("/health", getSystemHealth);
router.use("/email", emailRoutes);
router.use("/url", urlRoutes);
router.use("/screenshot", screenshotRoutes);
router.use("/history", historyRoutes);

export default router;
