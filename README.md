# ScamShield MERN Deployment Bundle

Clean, GitHub-ready deployment folder containing only the files required to build and run the MERN Stack (MongoDB + Express MVC + React Vite + Node/Python ML Worker) application.

## Structure

- `backend/` - Express MVC API (`config/`, `models/`, `services/`, `controllers/`, `routes/`, `.env.example`)
- `frontend/` - React Vite UI (`index.html`, `vite.config.js`, `src/`)
- `src/` - Independent ML feature extractors & JSON worker (`email_analyzer.py`, `ml_worker.py`, `screenshot_analyzer.py`, `inference.py`, `feature_extractor.py`, `data_pipeline.py`)
- `models/msg_phish_model.joblib` - URL phishing classifier (sole URL model)
- `models.00/email.joblib` - Email phishing model (paired with 18 Gmail/Workspace policy & metadata rules)
- `models.00/scamshield_model.pkl` - Screenshot visual phishing classifier (1,087 features)
- `requirements.txt` - Minimal Python ML runtime dependencies
- `package.json` & `Procfile` - Root install, frontend build, and Node start commands

## Push to GitHub

From inside this folder:

```bash
git init
git add .
git commit -m "Deploy ScamShield MERN MVC app"
git branch -M main
git remote add origin <your-github-repo-url>
git push -u origin main
```

## Run Locally or on Cloud Hosts

```bash
# 1. Install Python + Node dependencies
pip install -r requirements.txt
npm --prefix backend install
npm --prefix frontend install

# 2. Configure backend env (optional if running with default local JSON fallback)
cp backend/.env.example backend/.env

# 3. Build React frontend & start Express MVC server (serves API + built UI on one port)
npm run build
npm start
```

On Windows you can also double-click `run_deploy.bat`.
