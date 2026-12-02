
import streamlit as st
import joblib
import pandas as pd
import tempfile
from pathlib import Path
from feature_extractor import extract_features

PROJECT = Path(__file__).resolve().parent
MODEL_PATH = PROJECT / "models" / "scamshield_model.pkl"

st.set_page_config(
    page_title="ScamShield AI",
    page_icon="🛡️",
    layout="centered"
)

@st.cache_resource
def load_model():
    return joblib.load(MODEL_PATH)

st.title("🛡️ ScamShield AI")
st.caption("AI-powered Website Screenshot Phishing Detection")

st.subheader("Scan a Website Screenshot")

uploaded = st.file_uploader(
    "Upload website screenshot",
    type=["png", "jpg", "jpeg", "webp", "bmp"]
)

if uploaded:
    st.image(uploaded, caption="Uploaded Screenshot",
             use_container_width=True)

    if st.button("🔍 Scan Website", use_container_width=True):

        try:
            with tempfile.NamedTemporaryFile(
                delete=False, suffix=".png"
            ) as temp:
                temp.write(uploaded.getvalue())
                image_path = Path(temp.name)

            saved = load_model()
            features = extract_features(image_path)
            image_path.unlink(missing_ok=True)

            if features is None:
                st.error("Could not process this image.")
            else:
                columns = saved["feature_columns"]

                if len(columns) != len(features):
                    raise ValueError("Feature count mismatch!")

                row = pd.DataFrame([features], columns=columns)

                model = saved["model"]
                probabilities = model.predict_proba(row)[0]

                index = list(model.classes_).index(1)
                score = float(probabilities[index])
                threshold = float(saved["threshold"])

                st.divider()
                st.subheader("Scan Result")

                st.metric("Phishing Probability", f"{score*100:.2f}%")
                st.progress(min(max(score, 0), 1))

                if score >= threshold:
                    st.error("⚠️ PHISHING WEBSITE DETECTED")
                else:
                    st.success("✅ LEGITIMATE WEBSITE")

                st.caption(f"Decision Threshold: {threshold:.3f}")

                st.warning(
                    "ML prediction is not a guarantee. "
                    "Always verify the website URL."
                )

        except Exception as e:
            st.error(f"Prediction Error: {e}")

st.divider()
st.caption("ScamShield AI | Academic ML Project")
