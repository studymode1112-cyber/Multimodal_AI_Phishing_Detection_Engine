import React, { useState } from "react";
import { checkEmail } from "../services/apiClient.js";

export default function EmailDetector() {
  const [emailText, setEmailText] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  async function handleSubmit(event) {
    event.preventDefault();
    setError("");
    setResult(null);
    if (!emailText.trim()) {
      setError("Please enter an email address.");
      return;
    }

    setLoading(true);
    try {
      const data = await checkEmail(emailText);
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
        <h2>Email Checker</h2>
      </div>

      <form onSubmit={handleSubmit} className="form-stack">
        <input
          id="email-input"
          type="text"
          className="input-box"
          placeholder="Enter email address"
          value={emailText}
          onChange={(e) => setEmailText(e.target.value)}
        />

        <div className="actions">
          <button type="submit" className="btn-primary" disabled={loading}>
            {loading ? "Checking..." : "Check Email"}
          </button>
          <button
            type="button"
            className="btn-ghost"
            onClick={() => {
              setEmailText("");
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
                {result.prediction_id === 1 ? "PHISHING / POLICY RISK" : "LEGITIMATE"}
              </span>
              <h3>{result.prediction_id === 1 ? "Suspicious / Phishing Email" : "Safe Email"}</h3>
              {result.account_type && (
                <p className="hint-text">
                  {result.account_type}
                  {result.canonical_email ? ` · Canonical: ${result.canonical_email}` : ""}
                </p>
              )}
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
              {result.signals.map((sig) => (
                <li key={sig}>{sig}</li>
              ))}
            </ul>
          )}

          {result.notes && result.notes.length > 0 && (
            <ul className="reasons muted-list">
              {result.notes.map((note) => (
                <li key={note}>{note}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}
