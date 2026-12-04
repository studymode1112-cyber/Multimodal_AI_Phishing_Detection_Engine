import { Router } from "express";
import { checkEmail } from "../controllers/emailController.js";

const router = Router();
router.post("/check", checkEmail);

export default router;
