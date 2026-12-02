# Phishing Link Checker (Days 1–3)

An installable phishing-link checking product with a `HistGradientBoostingClassifier` URL model (`model-v1.0.0.joblib`), plain-English explanations, allow/block list overrides, TTL verdict caching, a Chromium browser extension, and an Admin Console.

## Project Structure

- `phishing_checker/models.py` — SQLAlchemy ORM schema (`urls`, `verdicts`, `lists`, `reports`, `model_versions`)
- `phishing_checker/db.py` — SQLite engine and transactional session helpers
- `phishing_checker/features.py` — URL normalization, 21 lexical/brand/TLD features, feature contributions, and plain-English explanations
- `phishing_checker/cache.py` — Thread-safe in-memory TTL verdict cache
- `phishing_checker/collector.py` — Public feed collector for OpenPhish, PhishTank, and Tranco/Umbrella top-sites
- `phishing_checker/train.py` — Model training, evaluation, and `model_versions` registration
- `phishing_checker/console.py` & `phishing_checker/templates/` — Admin Console (`/console`, `/console/lists`, `/console/reports`, `/console/models`)
- `phishing_checker/api.py` — FastAPI service (`/health`, `/verdict`, `/lists`, `/report`, plus Admin Console)
- `extension/` — Chromium Manifest V3 browser extension (`background.js`, `warning.html`, `popup.html`, `options.html`, `icons/`)
- `scripts/` — CLI utilities (`collect_data.py`, `import_phiusiil.py`, `retrain.py`, `benchmark_models.py`, `benchmark_dl.py`)
- `artifacts/model-v1.0.0.joblib` — Pre-trained `HistGradientBoostingClassifier` artifact (auto-registered on first startup)
- `tests/` — Automated tests (`test_pipeline.py`, `test_day2.py`, `test_day3.py`)

## Install & Run (Clean Machine)

### 1. Clone and install dependencies

```bash
git clone https://github.com/AdithyaND12/Phishing-url-browser-extention-.git
cd Phishing-url-browser-extention-
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Run all tests

```bash
python3 -m pytest tests/ -v
```

### 3. Start the API & Admin Console

On first startup, the server automatically initializes `data/phishing_checker.db` and registers `artifacts/model-v1.0.0.joblib`:

```bash
uvicorn phishing_checker.api:app --host 127.0.0.1 --port 8000
```

Open the Admin Console in your browser:
- **History & Top Flagged Domains:** `http://127.0.0.1:8000/console`
- **Allow & Block Lists:** `http://127.0.0.1:8000/console/lists`
- **Staff Reports:** `http://127.0.0.1:8000/console/reports`
- **Models & Metrics:** `http://127.0.0.1:8000/console/models`

### 4. Install & Use the Browser Extension (Chrome / Edge / Brave)

1. Open `chrome://extensions/` (or `edge://extensions/`).
2. Enable **Developer mode** (top right).
3. Click **Load unpacked** and select the `extension/` folder.
4. *(Optional)* Click the extension's **Extension Settings** to change the API URL (defaults to `http://127.0.0.1:8000`).
5. Test by visiting a lookalike URL such as `http://paypa1-security.xyz/login/verify` — the extension intercepts the navigation and displays the warning page with plain-English reasons and a **Report False Positive** button.

### 5. Query the API directly (optional)

```bash
curl -s -X POST http://127.0.0.1:8000/verdict \
  -H "Content-Type: application/json" \
  -d '{"url": "http://paypa1-security.xyz/login/verify"}'
```

## Optional: Collect Fresh Feeds & Retrain

```bash
python3 scripts/collect_data.py --phish-limit 2000 --benign-limit 3000
python3 scripts/retrain.py --preview
```
