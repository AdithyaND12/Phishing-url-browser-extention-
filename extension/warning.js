const DEFAULT_API_URL = "http://127.0.0.1:8000";

const params = new URLSearchParams(window.location.search);
const targetUrl = params.get("url") || "";
const score = parseFloat(params.get("score") || "1");
const source = params.get("source") || "model";

document.getElementById("blocked-url").textContent = targetUrl;
document.getElementById("risk-score").textContent = `${Math.round(score * 100)}%`;
document.getElementById("decision-source").textContent = source;

const reasonsList = document.getElementById("reasons-list");
let reasons = [];
try {
  reasons = JSON.parse(params.get("reasons") || "[]");
} catch {
  reasons = [];
}
if (!reasons.length) {
  reasons = ["This link matched known phishing patterns."];
}
for (const reason of reasons) {
  const li = document.createElement("li");
  li.textContent = reason;
  reasonsList.appendChild(li);
}

document.getElementById("btn-back").addEventListener("click", () => {
  if (window.history.length > 1) {
    window.history.back();
  } else {
    window.location.href = "about:blank";
  }
});

document.getElementById("btn-proceed").addEventListener("click", async () => {
  if (!targetUrl) return;
  await chrome.runtime.sendMessage({ type: "BYPASS_ONCE", url: targetUrl });
  window.location.href = targetUrl;
});

const reportBox = document.getElementById("report-box");
document.getElementById("btn-toggle-report").addEventListener("click", () => {
  reportBox.style.display = reportBox.style.display === "block" ? "none" : "block";
});

document.getElementById("btn-submit-report").addEventListener("click", async () => {
  const statusEl = document.getElementById("report-status");
  const notes = document.getElementById("report-notes").value.trim();
  const stored = await chrome.storage.sync.get({ apiUrl: DEFAULT_API_URL, apiKey: "" });
  const apiUrl = (stored.apiUrl || DEFAULT_API_URL).replace(/\/+$/, "");

  const headers = { "Content-Type": "application/json" };
  if (stored.apiKey) headers["X-API-Key"] = stored.apiKey;

  try {
    const resp = await fetch(`${apiUrl}/report`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        url: targetUrl,
        reported_label: "benign",
        reporter: "browser-extension",
        notes: notes || "Reported as false positive from warning page",
      }),
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    statusEl.textContent = "Report sent to your IT admin. Thank you!";
  } catch (err) {
    statusEl.style.color = "#b91c1c";
    statusEl.textContent = `Failed to send report: ${err.message}`;
  }
});
