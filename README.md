# 🛡️ Multimodal AI for Phishing Detection

<div align="center">

**An AI-powered cybersecurity system to detect phishing websites, malicious URLs, and fraudulent emails using Machine Learning.**

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Scikit-learn](https://img.shields.io/badge/Scikit--Learn-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white)
![Pandas](https://img.shields.io/badge/Pandas-150458?style=for-the-badge&logo=pandas&logoColor=white)
![NumPy](https://img.shields.io/badge/NumPy-013243?style=for-the-badge&logo=numpy&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white)
![Pillow](https://img.shields.io/badge/Pillow-Image%20Processing-yellow?style=for-the-badge&logo=python&logoColor=white)

</div>

---

## 📌 Overview

Phishing attacks use fake websites, malicious links, and fraudulent emails to steal sensitive information.

**Multimodal AI for Phishing Detection** is a Machine Learning-based project that identifies potential phishing threats through three independent detection models:

- 🖼️ Image-Based Phishing Detection
- 🔗 URL-Based Phishing Detection
- 📧 Email-Based Phishing Detection

The project provides an interactive Streamlit application to make phishing detection simple and accessible.

---

## 🚀 Key Features

- **Image Detection:** Analyzes website screenshots to identify phishing websites.
- **URL Detection:** Examines URL structure and characteristics to detect malicious links.
- **Email Detection:** Uses NLP to classify suspicious emails and messages.
- **Instant Prediction:** Generates phishing or legitimate classifications.
- **Confidence Scores:** Displays prediction probabilities where supported.
- **Interactive Interface:** Provides an easy-to-use Streamlit web application.

---

## 🧠 Detection Models

### 1. Image-Based Phishing Detection

<text> </text>

- **Algorithm:** Random Forest Classifier
- **Input:** Website screenshots
- **Feature Extraction:** Pixel values, color histograms, image statistics, and shape features.
- **Approach:** Image preprocessing, feature extraction, and classification.
- **Initial Accuracy:** Approximately 78%.

### 2. URL-Based Phishing Detection

- **Algorithm:** Random Forest Classifier
- **Input:** Website URLs
- **Feature Extraction:** 24 lexical and structural URL features.
- **Approach:** Dataset cleaning, feature analysis, model training, and evaluation.
- **Model Comparison:** 14 Machine Learning classifiers evaluated.
- **Random Forest Accuracy:** 90.40%.

### 3. Email-Based Phishing Detection

- **Algorithm:** Linear Support Vector Classifier (LinearSVC)
- **Input:** Email and message content
- **Feature Extraction:** TF-IDF Vectorization
- **Approach:** Text preprocessing and Machine Learning classification.

---

## 📊 Model Performance

| Model | Accuracy |
|---|---:|
| Image – Random Forest | 78% (Initial Baseline) |
| URL – Random Forest | 90.40% |
| Email – LinearSVC | To be updated |

*Accuracy values represent individual model evaluations, not combined system accuracy.*

---

## 🛠️ Technologies Used

| Category | Technologies |
|---|---|
| Programming | Python |
| Machine Learning | Scikit-learn |
| Algorithms | Random Forest, LinearSVC, Decision Tree |
| Boosting Models | LightGBM, XGBoost |
| Data Processing | Pandas, NumPy |
| NLP | TF-IDF |
| Image Processing | Pillow (PIL) |
| Visualization | Matplotlib, Seaborn |
| Web Application | Streamlit |

---

## 🖥️ Application Preview

*Screenshots of the Streamlit application and prediction results will be added here.*

<!-- Add your actual application screenshots here -->

---

## 📁 Project Structure

```text
Multimodal-AI-for-Phishing-Detection/
│
├── app.py
├── requirements.txt
│
├── models/
│
├── data/
│   ├── raw/
│   └── processed/
│
├── notebooks/
│
├── src/
│
├── reports/
│
├── tests/
│
└── README.md
```

*Actual folder and file names may vary according to the repository implementation.*

---

## ⚙️ Installation & Usage

### 1. Clone the Repository

```bash
git clone YOUR_REPOSITORY_URL
cd YOUR_PROJECT_FOLDER
```

### 2. Create a Virtual Environment

```bash
python -m venv .venv
```

### 3. Activate the Environment

**Windows:**

```bash
.venv\Scripts\activate
```

### 4. Install Dependencies

```bash
pip install -r requirements.txt
```

### 5. Run the Application

```bash
streamlit run app.py
```

Open the local URL displayed in the terminal to access the application.

---

## 🔮 Future Improvements

- Improve image detection using advanced image classification techniques.
- Train models on larger and more diverse phishing datasets.
- Integrate all three detection models into a unified risk assessment system.
- Add Explainable AI (XAI) for better prediction insights.
- Develop a browser extension for real-time phishing detection.

---

## ⚠️ Disclaimer

This project is developed for educational and research purposes. Machine Learning predictions are estimates and do not guarantee that a website, URL, or email is safe or malicious.

---

## 👨‍💻 Author

**Shivam Kumar**

B.Tech – Artificial Intelligence & Machine Learning

---

<div align="center">

**🛡️ Making Digital Interactions Safer Through AI & Machine Learning.**

</div>
