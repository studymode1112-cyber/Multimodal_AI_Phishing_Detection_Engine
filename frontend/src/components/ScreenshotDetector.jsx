import React, { useState } from "react";
import { checkScreenshot } from "../services/apiClient.js";

export default function ScreenshotDetector() {
  const [file, setFile] = useState(null);
  const [previewUrl, setPreviewUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  function handleFileChange(event) {
    setError("");
    setResult(null);
    const chosen = event.target.files?.[0];
    if (!chosen) {
      setFile(null);
      setPreviewUrl("");
      return;
    }
    if (chosen.size > 15 * 1024 * 1024) {
      setError("Please select an image smaller than 15 MB.");
      return;
    }
    setFile(chosen);
    const reader = new FileReader();
    reader.onload = () => setPreviewUrl(String(reader.result || ""));
    reader.readAsDataURL(chosen);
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
