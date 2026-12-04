const API_BASE = (import.meta.env.VITE_API_BASE || "").replace(/\/+$/, "");

async function requestJson(path, options = {}) {
  const response = await fetch(`${API_BASE}${path}`, options);
  let payload = null;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }
  if (!response.ok) {
    throw new Error((payload && payload.error) || `Request failed (${response.status})`);
  }
  return payload;
}

export function fetchHealth() {
  return requestJson("/api/health");
}

export function checkEmail(email, metadata = null) {
  const body = metadata && Object.keys(metadata).length > 0 ? { email, metadata } : { email };
  return requestJson("/api/email/check", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

export function fetchUrlModels() {
  return requestJson("/api/url/models");
}

export function checkUrl(url, urlModel) {
  return requestJson("/api/url/check", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url, url_model: urlModel }),
  });
}

export function checkUrlBatch(text, urlModel) {
  return requestJson("/api/url/batch", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text, url_model: urlModel }),
  });
}

export function fetchUrlPerformance() {
  return requestJson("/api/url/performance");
}

export function checkScreenshot(file) {
  const formData = new FormData();
  formData.append("screenshot", file);
  return requestJson("/api/screenshot/check", {
    method: "POST",
    body: formData,
  });
}

export function fetchHistory(modality = "") {
  const qs = modality ? `?modality=${encodeURIComponent(modality)}` : "";
  return requestJson(`/api/history${qs}`);
}

export function deleteHistoryItem(id) {
  return requestJson(`/api/history/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export function clearHistory(modality = "") {
  const qs = modality ? `?modality=${encodeURIComponent(modality)}` : "";
  return requestJson(`/api/history${qs}`, { method: "DELETE" });
}
