import React, { useState } from "react";
import { checkUrl } from "../services/apiClient.js";

export default function UrlDetector() {
  const [urlInput, setUrlInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  async function handleSubmit(event) {
    event.preventDefault();
    setError("");
    setResult(null);
    if (!urlInput.trim()) {
      setError("Please enter a website URL.");
      return;
    }

    setLoading(true);
    try {
      const data = await checkUrl(urlInput, "msg_phish_model");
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
        <h2>URL Checker</h2>
        <p className="hint-text">
          How to enter: paste a full website URL (e.g. <code>https://example.com/login</code>).
        </p>
      </div>

      <form onSubmit={handleSubmit} className="form-stack">
        <input
          id="url-input"
          type="text"
          className="input-box"
          placeholder="e.g. https://example.com/login"
          value={urlInput}
          onChange={(e) => setUrlInput(e.target.value)}
        />
        <div className="actions">
          <button type="submit" className="btn-primary" disabled={loading}>
            {loading ? "Checking..." : "Check URL"}
          </button>
          <button
            type="button"
            className="btn-ghost"
            onClick={() => {
              setUrlInput("");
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
              <h3>{result.prediction_id === 1 ? "Phishing URL Detected" : "Safe Website URL"}</h3>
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
