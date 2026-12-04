# Multimodal Phishing Detection Engine (ScamShield)

**Live Demo:** https://scamshield-phishing-detector.vercel.app/

A multimodal phishing detection web application with three independent Machine Learning detectors:

- **Email Detection** (`models/email.joblib`) — Policy-grounded email/sender auditing + Random Forest classification (`src/email_analyzer.py`).
- **URL Detection** (`models/msg_phish_model.joblib`) — TF-IDF URL classification + lexical/obfuscation risk signals (`src/feature_extractor.py`, `src/inference.py`).
- **Screenshot Detection** (`models/scamshield_model.pkl`) — 1,087-feature visual layout analysis (`src/screenshot_analyzer.py`).

---

## Project Structure

```text
Multimodal_AI_Phishing_Detection_Engine/
├── api/
│   └── index.py               # Vercel FastAPI serverless entrypoint
├── backend/                   # Local Express MVC backend (spawns src/ml_worker.py)
├── frontend/                  # React + Vite frontend
├── models/
│   ├── email.joblib
│   ├── msg_phish_model.joblib
│   └── scamshield_model.pkl
├── notebook/
│   └── ScamShield_Image_Phishing_ML.ipynb
├── src/
│   ├── data_pipeline.py
│   ├── email_analyzer.py
│   ├── feature_extractor.py
│   ├── inference.py
│   ├── ml_worker.py
│   └── screenshot_analyzer.py
├── .python-version
├── .vercelignore
├── package.json
├── requirements.txt
└── vercel.json
```

---

## Deploying on Vercel

1. Push this repository to GitHub.
2. Import the repository into Vercel (keep the **Root Directory** as `.`).
3. *(Optional)* Add `MONGO_URI` in Vercel Project Environment Variables if you want persistent scan history in MongoDB Atlas (otherwise scan history uses ephemeral `/tmp` storage without blocking predictions).
4. Deploy — `vercel.json` builds `frontend/` with Vite into `frontend/dist` and routes `/api/*` requests to `api/index.py`.

---

## Running Locally

### Option 1: Express + Python Worker + React UI

```bash
python -m pip install -r requirements.txt
npm run install:node
npm run build
npm start
```

### Option 2: FastAPI + Vite Dev Server

```bash
python -m pip install -r requirements.txt
uvicorn api.index:app --host 127.0.0.1 --port 5050
npm --prefix frontend install
npm --prefix frontend run dev
```

---

## Disclaimer

This project is developed for educational and research purposes. Machine learning predictions are estimates and do not guarantee that a website, URL, or email is safe or malicious.
