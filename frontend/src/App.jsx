import React, { useEffect, useState } from "react";
import EmailDetector from "./components/EmailDetector.jsx";
import UrlDetector from "./components/UrlDetector.jsx";
import ScreenshotDetector from "./components/ScreenshotDetector.jsx";
import { fetchHealth } from "./services/apiClient.js";

const TABS = [
  { id: "email", label: "Email" },
  { id: "url", label: "URL" },
  { id: "screenshot", label: "Screenshot" },
];

export default function App() {
  const [activeTab, setActiveTab] = useState("email");
  const [offlineError, setOfflineError] = useState("");

  async function checkBackend() {
    try {
      await fetchHealth();
      setOfflineError("");
    } catch (err) {
      setOfflineError(err.message || "Backend service offline");
    }
  }

  useEffect(() => {
    checkBackend();
  }, []);

  return (
    <div className="page">
      <header className="hero">
        <span className="hero-pill">Phishing Protection Suite</span>
        <h1>ScamShield AI</h1>
        <p>Easy &amp; independent checking for Emails, URLs, and Webpage Screenshots.</p>
      </header>

      {offlineError && (
        <div className="msg-error banner">
          <span>API offline ({offlineError}).</span>
          <button type="button" className="btn-ghost btn-sm" onClick={checkBackend}>
            Retry
          </button>
        </div>
      )}

      <nav className="tabs" aria-label="Detectors">
        {TABS.map((tab) => (
          <button
            key={tab.id}
            type="button"
            className={`tab-btn ${activeTab === tab.id ? "active" : ""}`}
            onClick={() => setActiveTab(tab.id)}
          >
            {tab.label}
          </button>
        ))}
      </nav>

      <main>
        {activeTab === "email" && <EmailDetector />}
        {activeTab === "url" && <UrlDetector />}
        {activeTab === "screenshot" && <ScreenshotDetector />}
      </main>
    </div>
  );
}
