# 🛡️ Multimodal AI for Phishing Detection – ScamShield

<div align="center">

**An AI-powered cybersecurity system that detects phishing emails, malicious URLs, and fraudulent websites using Machine Learning and Multimodal Analysis.**

Protecting digital interactions through intelligent threat detection.

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![React](https://img.shields.io/badge/React-20232A?style=for-the-badge&logo=react&logoColor=61DAFB)
![Vite](https://img.shields.io/badge/Vite-646CFF?style=for-the-badge&logo=vite&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![Scikit Learn](https://img.shields.io/badge/Scikit--Learn-F7931E?style=for-the-badge&logo=scikit--learn&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)
![Vercel](https://img.shields.io/badge/Deployed%20on-Vercel-black?style=for-the-badge&logo=vercel&logoColor=white)

</div>

---

## 📌 Overview

Phishing attacks are one of the most common cybersecurity threats. Attackers create fraudulent emails, malicious URLs, and fake websites to steal sensitive information such as passwords, banking credentials, and personal data.

**ScamShield – Multimodal AI for Phishing Detection** is a Machine Learning-powered web application designed to identify potential phishing threats through three independent detection engines.

Unlike traditional phishing detection systems that rely on a single input type, ScamShield analyzes emails, URLs, and website screenshots using dedicated Machine Learning pipelines.

### 🔍 Three Independent Detection Engines

- 📧 **Email Detection:** Analyzes email content and sender-related security signals.
- 🔗 **URL Detection:** Examines URL patterns, lexical characteristics, and suspicious obfuscation techniques.
- 🖼️ **Screenshot Detection:** Analyzes visual website layouts and image-based features to identify suspicious websites.

The application combines these detection capabilities into a unified web interface built with React and FastAPI.

---

## 🚀 Key Features

- **Multimodal Detection:** Three independent Machine Learning detection systems.
- **Email Security Analysis:** Evaluates email content and sender-related security indicators.
- **Intelligent URL Analysis:** Uses TF-IDF-based classification and lexical risk signals.
- **Visual Phishing Detection:** Analyzes website screenshots using 1,087 extracted visual features.
- **Instant Predictions:** Generates phishing or legitimate classifications.
- **Risk Indicators:** Provides detection results and relevant security signals.
- **Independent Models:** Each detector operates through its own inference pipeline.
- **Modern Web Interface:** Interactive React-based frontend.
- **REST API:** FastAPI-powered backend for prediction requests.
- **Cloud Deployment:** Designed for deployment through Vercel.

---

## 🧠 Machine Learning Detection Engines

### 1. 📧 Email-Based Phishing Detection

<details>
<summary><b>View Email Detection Details</b></summary>

**Model:** Random Forest Classifier

**Model File:** `models/email.joblib`

**Implementation:** `src/email_analyzer.py`

**Input:** Email content and sender information.

**Approach:**

- Analyzes email content for suspicious language and phishing indicators.
- Examines sender-related information and domain signals.
- Uses policy-grounded email and sender auditing.
- Applies Machine Learning classification to identify potential phishing emails.

**Output:** Phishing or legitimate classification with relevant security findings.

</details>

### 2. 🔗 URL-Based Phishing Detection

<details>
<summary><b>View URL Detection Details</b></summary>

**Model:** TF-IDF-based Machine Learning Classifier

**Model File:** `models/msg_phish_model.joblib`

**Implementation:**
- `src/feature_extractor.py`
- `src/inference.py`

**Input:** Website URLs.

**Approach:**

- Processes URL strings for Machine Learning inference.
- Uses TF-IDF-based URL representation.
- Analyzes lexical and structural URL characteristics.
- Identifies suspicious patterns and potential obfuscation techniques.
- Combines model predictions with additional URL risk signals.

**Output:** Phishing or legitimate URL classification with relevant risk indicators.

</details>

### 3. 🖼️ Screenshot-Based Phishing Detection

<details>
<summary><b>View Screenshot Detection Details</b></summary>

**Model:** Random Forest Classifier

**Model File:** `models/scamshield_model.pkl`

**Implementation:** `src/screenshot_analyzer.py`

**Input:** Website screenshots.

**Feature Extraction:** 1,087 visual features.

**Approach:**

- Processes uploaded website screenshots.
- Extracts pixel-level and visual layout information.
- Analyzes color distributions and image statistics.
- Extracts structural and shape-related visual features.
- Uses the trained Machine Learning model to classify suspicious website appearances.

**Output:** Phishing or legitimate website classification.

</details>

---

## 📊 Model Performance

The project evaluates its detection engines independently.

| Detection Engine | Model | Evaluation |
|---|---|---|
| Screenshot Detection | Random Forest | Initial baseline: approximately 78% |
| URL Detection | TF-IDF-based Classifier | Evaluation pending |
| Email Detection | Random Forest | Evaluation pending |

**Note:** Performance values represent individual model evaluations. They are not combined system accuracy. Final results should be updated using the evaluation reports of the currently deployed model files.

---

## 🏗️ System Architecture

ScamShield follows a modular architecture that separates the frontend, backend, and Machine Learning inference components.

```text
                 USER
                   |
                   ▼
          REACT + VITE FRONTEND
                   |
                   ▼
             REST API
                   |
                   ▼
             FASTAPI BACKEND
                   |
          ┌────────┼────────┐
          |        |        |
          ▼        ▼        ▼
        EMAIL     URL    SCREENSHOT
       ENGINE   ENGINE     ENGINE
          |        |        |
          ▼        ▼        ▼
       EMAIL     TF-IDF   VISUAL
       MODEL     MODEL    MODEL
          |        |        |
          └────────┼────────┘
                   |
                   ▼
           PREDICTION RESULTS
                   |
                   ▼
             USER INTERFACE
```

Each detection engine processes its respective input independently and returns its prediction through the API.

---

## 🛠️ Technologies Used

| Category | Technologies |
|---|---|
| Programming Language | Python, JavaScript |
| Frontend | React, Vite |
| Backend API | FastAPI |
| Local Backend | Node.js, Express.js |
| Machine Learning | Scikit-learn |
| Algorithms | Random Forest, TF-IDF-based Classification |
| NLP | TF-IDF Vectorization |
| Image Processing | Pillow (PIL), NumPy |
| Data Processing | Pandas, NumPy |
| Model Serialization | Joblib, Pickle |
| Database | MongoDB Atlas (Optional) |
| Deployment | Vercel |
| Version Control | Git, GitHub |

---

## 📁 Project Structure

```text
Multimodal_AI_Phishing_Detection_Engine/
│
├── api/
│   └── index.py
│       └── Vercel FastAPI serverless entrypoint
│
├── backend/
│   └── Express MVC backend
│       └── Spawns Python ML worker locally
│
├── frontend/
│   └── React + Vite application
│
├── models/
│   ├── email.joblib
│   ├── msg_phish_model.joblib
│   └── scamshield_model.pkl
│
├── notebook/
│   └── ScamShield_Image_Phishing_ML.ipynb
│
├── src/
│   ├── data_pipeline.py
│   ├── email_analyzer.py
│   ├── feature_extractor.py
│   ├── inference.py
│   ├── ml_worker.py
│   └── screenshot_analyzer.py
│
├── .python-version
├── .vercelignore
├── package.json
├── requirements.txt
├── vercel.json
└── README.md
```

---

## ⚙️ Installation & Local Setup

### Prerequisites

Make sure the following are installed:

- Python
- Node.js and npm
- Git

### 1. Clone the Repository

```bash
git clone YOUR_REPOSITORY_URL
cd Multimodal_AI_Phishing_Detection_Engine
```

### 2. Create a Python Virtual Environment

```bash
python -m venv .venv
```

### 3. Activate the Virtual Environment

**Windows:**

```bash
.venv\Scripts\activate
```

**Linux / macOS:**

```bash
source .venv/bin/activate
```

### 4. Install Python Dependencies

```bash
python -m pip install -r requirements.txt
```

---

## ▶️ Running the Application

ScamShield supports two local execution approaches.

### Option 1: Express Backend + Python Worker + React Frontend

Install Node.js dependencies:

```bash
npm run install:node
```

Build the frontend:

```bash
npm run build
```

Start the application:

```bash
npm start
```

### Option 2: FastAPI + Vite Development Servers

**Terminal 1 – Start FastAPI:**

```bash
uvicorn api.index:app --host 127.0.0.1 --port 5050
```

**Terminal 2 – Start React + Vite:**

```bash
npm --prefix frontend install
npm --prefix frontend run dev
```

Open the local frontend URL displayed by Vite in your browser.

---

## ☁️ Deployment on Vercel

ScamShield is configured for deployment using Vercel with a React + Vite frontend and FastAPI serverless backend.

### Deployment Steps

**1. Push the project to GitHub**

Ensure that the complete project structure and required model files are committed to the repository.

**2. Import the Repository into Vercel**

- Open [Vercel](https://vercel.com/).
- Select Add New Project.
- Import your GitHub repository.
- Keep the Root Directory set to `.`.

**3. Configure Environment Variables**

Add the following variable if MongoDB-based persistent scan history is required:

```env
MONGO_URI=your_mongodb_connection_string
```

MongoDB is optional. Without it, scan history uses temporary `/tmp` storage and may not persist across serverless executions.

**4. Deploy**

Vercel uses the project's `vercel.json` configuration to build the frontend and route API requests to the FastAPI entrypoint.

**Deployment Configuration:**

- Frontend: React + Vite
- Backend: FastAPI
- Hosting: Vercel
- API Routes: `/api/*`
- Build Output: `frontend/dist`

**Note:** Successful deployment also depends on Vercel's serverless runtime limits, Python dependency compatibility, and the size of the bundled Machine Learning models. The deployment configuration should be tested with all three prediction endpoints.

---

## 🔐 Security & Limitations

- Machine Learning predictions are based on learned patterns and extracted features.
- New or previously unseen phishing techniques may not always be detected.
- A legitimate-looking website may still be malicious.
- Prediction confidence does not guarantee actual website safety.
- Uploaded screenshots and email content should be handled carefully because they may contain sensitive information.
- The system is intended as an additional security layer, not a replacement for professional cybersecurity solutions.

---

## 🔮 Future Improvements

- Improve detection performance using larger and more diverse datasets.
- Integrate Explainable AI (XAI) for better prediction transparency.
- Introduce a unified risk-scoring mechanism across all three detectors.
- Develop real-time browser-based phishing protection.
- Add continuous model evaluation and monitoring.
- Improve detection against zero-day phishing attacks.
- Expand visual analysis using advanced computer vision techniques.

---

## ⚠️ Disclaimer

This project is developed for educational and research purposes. Machine Learning predictions are estimates and do not guarantee that a website, URL, or email is safe or malicious.

Users should independently verify suspicious links, websites, and emails before sharing sensitive information.

---

<div align="center">

### 🛡️ ScamShield

**Making Digital Interactions Safer Through Artificial Intelligence & Machine Learning.**

*Built with Machine Learning, Computer Vision, and Web Technologies.*

</div>
