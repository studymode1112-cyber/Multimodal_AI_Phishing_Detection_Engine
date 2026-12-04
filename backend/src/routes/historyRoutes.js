import { Router } from "express";
import {
  clearHistory,
  getHistory,
  removeHistoryItem,
} from "../controllers/historyController.js";

const router = Router();
router.get("/", getHistory);
router.delete("/:id", removeHistoryItem);
router.delete("/", clearHistory);

export default router;
