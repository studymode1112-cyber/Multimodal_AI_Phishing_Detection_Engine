import React, { useState } from "react";
import { checkScreenshot } from "../services/apiClient.js";

const MAX_UPLOAD_BYTES = 15 * 1024 * 1024;
const SERVERLESS_SAFE_BYTES = 3.5 * 1024 * 1024;

function compressImageIfNeeded(file) {
  if (file.size <= SERVERLESS_SAFE_BYTES) {
    return Promise.resolve(file);
  }

  return new Promise((resolve, reject) => {
    const img = new Image();
    const objectUrl = URL.createObjectURL(file);

    img.onload = () => {
      URL.revokeObjectURL(objectUrl);
      const maxDim = 1600;
      const scale = Math.min(1, maxDim / Math.max(img.width, img.height));
      const canvas = document.createElement("canvas");
      canvas.width = Math.max(2, Math.round(img.width * scale));
      canvas.height = Math.max(2, Math.round(img.height * scale));
      const ctx = canvas.getContext("2d");
      if (!ctx) {
        reject(new Error("Could not prepare image for upload."));
        return;
      }
      ctx.drawImage(img, 0, 0, canvas.width, canvas.height);

      const exportAtQuality = (quality) =>
        new Promise((res) => canvas.toBlob(res, "image/jpeg", quality));

      exportAtQuality(0.88)
        .then((blob) => {
          if (blob && blob.size <= SERVERLESS_SAFE_BYTES) return blob;
          return exportAtQuality(0.72);
        })
        .then((blob) => {
          if (!blob || blob.size > 4.2 * 1024 * 1024) {
            reject(new Error("Image is still too large after compression. Please use a smaller screenshot (< 4 MB)."));
            return;
          }
          const baseName = file.name.replace(/\.[^.]+$/, "") || "screenshot";
          resolve(new File([blob], `${baseName}.jpg`, { type: "image/jpeg" }));
        })
        .catch(() => reject(new Error("Failed to process screenshot image.")));
    };

    img.onerror = () => {
      URL.revokeObjectURL(objectUrl);
      reject(new Error("Please select a valid PNG, JPG, WEBP, or BMP image."));
    };

    img.src = objectUrl;
  });
}

export default function ScreenshotDetector() {
  const [file, setFile] = useState(null);
  const [previewUrl, setPreviewUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  async function handleFileChange(event) {
    setError("");
    setResult(null);
    const chosen = event.target.files?.[0];
    if (!chosen) {
      setFile(null);
      setPreviewUrl("");
      return;
    }
    if (chosen.size > MAX_UPLOAD_BYTES) {
      setError("Please select an image smaller than 15 MB.");
      return;
    }
    try {
      const prepared = await compressImageIfNeeded(chosen);
      setFile(prepared);
      const reader = new FileReader();
      reader.onload = () => setPreviewUrl(String(reader.result || ""));
      reader.readAsDataURL(prepared);
    } catch (err) {
      setFile(null);
      setPreviewUrl("");
      setError(err.message);
    }
  }

  async function handleSubmit(event) {
    event.preventDefault();
    setError("");
    setResult(null);
    if (!file) {
      setError("Please select a webpage screenshot image.");
      return;
    }

    setLoading(true);
    try {
      const data = await checkScreenshot(file);
      setResult(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <section className="card">
      <div className="card-head">
        <h2>Screenshot Checker</h2>
        <p className="hint-text">
          How to enter: upload a webpage screenshot image in PNG, JPG, or WEBP format.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="form-stack">
        <label htmlFor="screenshot-input" className="drop-area">
          <input
            id="screenshot-input"
            type="file"
            accept="image/png,image/jpeg,image/webp,image/bmp"
            onChange={handleFileChange}
          />
          <span>{file ? `Selected: ${file.name}` : "Click to choose a screenshot image"}</span>
        </label>

        {previewUrl && (
          <div className="preview-box">
            <img src={previewUrl} alt="Screenshot preview" />
          </div>
        )}

        <div className="actions">
          <button type="submit" className="btn-primary" disabled={loading}>
            {loading ? "Checking..." : "Check Screenshot"}
          </button>
          <button
            type="button"
            className="btn-ghost"
            onClick={() => {
              setFile(null);
              setPreviewUrl("");
              setResult(null);
              setError("");
            }}
          >
            Clear
          </button>
        </div>
      </form>

      {error && <div className="msg-error">{error}</div>}

      {result && (
        <div className={`result-box ${result.prediction_id === 1 ? "is-danger" : "is-safe"}`}>
          <div className="result-header">
            <div>
              <span className="result-tag">
                {result.prediction_id === 1 ? "PHISHING" : "LEGITIMATE"}
              </span>
              <h3>{result.prediction_id === 1 ? "Phishing Page Layout" : "Safe Page Layout"}</h3>
            </div>
            <div className="result-score">
              <strong>{(result.phishing_probability * 100).toFixed(1)}%</strong>
              <span>Risk Score</span>
            </div>
          </div>

          <div className="bar-track">
            <div
              className={`bar-fill ${result.prediction_id === 1 ? "fill-danger" : "fill-safe"}`}
              style={{ width: `${Math.round(result.phishing_probability * 100)}%` }}
            />
          </div>

          {result.signals && result.signals.length > 0 && (
            <ul className="reasons">
              {result.signals.slice(0, 4).map((sig) => (
                <li key={sig}>{sig}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}
