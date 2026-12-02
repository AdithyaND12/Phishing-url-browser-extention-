const DEFAULT_API_URL = "http://127.0.0.1:8000";

async function load() {
  const stored = await chrome.storage.sync.get({
    apiUrl: DEFAULT_API_URL,
    apiKey: "",
    enabled: true,
  });
  document.getElementById("api-url").value = stored.apiUrl;
  document.getElementById("api-key").value = stored.apiKey;
  document.getElementById("enabled").checked = stored.enabled;
}

document.getElementById("btn-save").addEventListener("click", async () => {
  const apiUrl = document.getElementById("api-url").value.trim() || DEFAULT_API_URL;
  const apiKey = document.getElementById("api-key").value.trim();
  const enabled = document.getElementById("enabled").checked;
  await chrome.storage.sync.set({ apiUrl, apiKey, enabled });
  document.getElementById("status").textContent = "Settings saved.";
});

load();
