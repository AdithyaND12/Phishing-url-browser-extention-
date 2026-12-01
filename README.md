# Phishing Link Checker (Day 1 & Day 2)

An explainable phishing URL classification service with a SQLite/SQLAlchemy data model, public feed collectors, a `HistGradientBoostingClassifier` model (`model-v1.0.0.joblib`), plain-English per-feature explanations, allow/block list overrides, and TTL verdict caching.

## Project Structure

- `phishing_checker/models.py` — SQLAlchemy ORM schema (`urls`, `verdicts`, `lists`, `reports`, `model_versions`)
- `phishing_checker/db.py` — SQLite engine and transactional session helpers
- `phishing_checker/features.py` — URL normalization, 21 lexical/brand/TLD features, model-driven feature contributions, and plain-English explanations
- `phishing_checker/cache.py` — Thread-safe in-memory TTL verdict cache
- `phishing_checker/collector.py` — Public feed collector for OpenPhish, PhishTank, and Tranco/Umbrella top-sites
- `phishing_checker/train.py` — Model training, evaluation, and `model_versions` registration
- `phishing_checker/api.py` — FastAPI service (`/health`, `/verdict`, `/lists`, `/report`)
- `scripts/collect_data.py` — CLI to collect phishing and benign URLs into SQLite
- `scripts/import_phiusiil.py` — CLI to import the PhiUSIIL CSV dataset into SQLite
- `scripts/retrain.py` — CLI to train/preview/activate model versions
- `scripts/benchmark_models.py` / `scripts/benchmark_dl.py` — Model benchmark scripts (results recorded in `test.txt`)
- `artifacts/model-v1.0.0.joblib` — Pre-trained `HistGradientBoostingClassifier` artifact (auto-registered on first startup)
- `tests/test_pipeline.py` & `tests/test_day2.py` — Automated tests for features, list overrides, caching, and API verdicts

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

### 3. Start the API server

On first startup, the API automatically initializes `data/phishing_checker.db` and registers the bundled `artifacts/model-v1.0.0.joblib` model:

```bash
uvicorn phishing_checker.api:app --host 127.0.0.1 --port 8000
```

### 4. Query a verdict (with plain-English reasons & caching)

```bash
curl -s -X POST http://127.0.0.1:8000/verdict \
  -H "Content-Type: application/json" \
  -d '{"url": "http://paypa1-security.xyz/login/verify"}'
```

### 5. Manage Allow & Block Lists (subdomain-aware overrides)

```bash
# Add an allowlist domain (covers subdomains like portal.example.com)
curl -s -X POST http://127.0.0.1:8000/lists \
  -H "Content-Type: application/json" \
  -d '{"list_type": "allowlist", "pattern": "example.com", "source": "admin", "reason": "Trusted company domain"}'

# List active entries
curl -s http://127.0.0.1:8000/lists

# Remove an entry by ID
curl -s -X DELETE http://127.0.0.1:8000/lists/1
```

## Optional: Collect Fresh Feeds & Retrain

```bash
# Collect phishing URLs (OpenPhish, PhishTank) and benign URLs (Tranco/Umbrella)
python3 scripts/collect_data.py --phish-limit 2000 --benign-limit 3000

# Train and register a new active model version (or pass --preview to inspect metrics first)
python3 scripts/retrain.py
```
