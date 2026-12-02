const DEFAULT_API_URL = "http://127.0.0.1:8000";
const bypassUrls = new Map(); // url -> expiry timestamp ms

async function getSettings() {
  const stored = await chrome.storage.sync.get({
    apiUrl: DEFAULT_API_URL,
    apiKey: "",
    enabled: true,
  });
  return {
    apiUrl: (stored.apiUrl || DEFAULT_API_URL).replace(/\/+$/, ""),
    apiKey: stored.apiKey || "",
    enabled: stored.enabled !== false,
  };
}

function isBypassed(url) {
  const exp = bypassUrls.get(url);
  if (!exp) return false;
  if (Date.now() > exp) {
    bypassUrls.delete(url);
    return false;
  }
  return true;
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg && msg.type === "BYPASS_ONCE" && msg.url) {
    bypassUrls.set(msg.url, Date.now() + 60 * 1000);
    sendResponse({ ok: true });
    return true;
  }
  if (msg && msg.type === "CHECK_URL" && msg.url) {
    checkUrl(msg.url).then(sendResponse).catch((err) => sendResponse({ error: String(err) }));
    return true;
  }
  return false;
});

async function checkUrl(targetUrl) {
  const settings = await getSettings();
  const headers = { "Content-Type": "application/json" };
  if (settings.apiKey) {
    headers["X-API-Key"] = settings.apiKey;
  }
  const resp = await fetch(`${settings.apiUrl}/verdict`, {
    method: "POST",
    headers,
    body: JSON.stringify({ url: targetUrl }),
  });
  if (!resp.ok) {
    throw new Error(`API returned ${resp.status}`);
  }
  return resp.json();
}

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const url = details.url || "";
  if (!url.startsWith("http://") && !url.startsWith("https://")) return;

  const settings = await getSettings();
  if (!settings.enabled) return;

  // Never intercept calls to the checker API / console itself
  if (url.startsWith(settings.apiUrl)) return;
  if (isBypassed(url)) return;

  try {
    const result = await checkUrl(url);
    if (result && result.verdict === "phishing") {
      const params = new URLSearchParams({
        url: result.normalized_url || url,
        score: String(result.score ?? 1),
        source: result.decision_source || "model",
        verdict_id: String(result.verdict_id || ""),
        reasons: JSON.stringify(result.reasons || []),
      });
      const warningPage = chrome.runtime.getURL(`warning.html?${params.toString()}`);
      await chrome.tabs.update(details.tabId, { url: warningPage });
    }
  } catch (err) {
    // Fail open if local server is unreachable so browsing is not broken
    console.warn("[Phishing Link Checker] API check skipped:", err);
  }
});
