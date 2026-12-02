const DEFAULT_API_URL = "http://127.0.0.1:8000";

let activeUrl = "";

async function init() {
  const stored = await chrome.storage.sync.get({ apiUrl: DEFAULT_API_URL });
  const apiUrl = (stored.apiUrl || DEFAULT_API_URL).replace(/\/+$/, "");
  document.getElementById("link-console").href = `${apiUrl}/console`;
  document.getElementById("link-options").addEventListener("click", (e) => {
    e.preventDefault();
    chrome.runtime.openOptionsPage();
  });

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  activeUrl = (tab && tab.url) || "";
  document.getElementById("current-url").textContent = activeUrl || "No active HTTP/HTTPS page";
}

document.getElementById("btn-check").addEventListener("click", async () => {
  const box = document.getElementById("result-box");
  if (!activeUrl.startsWith("http://") && !activeUrl.startsWith("https://")) {
    box.style.display = "block";
    box.className = "result safe";
    box.textContent = "Only HTTP/HTTPS pages are checked.";
    return;
  }
  box.style.display = "block";
  box.className = "result safe";
  box.textContent = "Checking...";

  const resp = await chrome.runtime.sendMessage({ type: "CHECK_URL", url: activeUrl });
  if (resp && resp.error) {
    box.className = "result phish";
    box.textContent = `Error: ${resp.error}`;
    return;
  }
  const pct = Math.round((resp.score || 0) * 100);
  box.className = `result ${resp.verdict === "phishing" ? "phish" : "safe"}`;
  box.textContent = `${resp.verdict.toUpperCase()} (${pct}% risk, via ${resp.decision_source})`;
});

init();
