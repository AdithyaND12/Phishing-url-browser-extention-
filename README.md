# Phishing Link Checker (Day 1: Data & Baseline)

A phishing URL classification service with a SQLite/SQLAlchemy data model, public feed collectors, a trained `scikit-learn` baseline model, and a minimal FastAPI verdict API.

## Project Structure

- `phishing_checker/models.py` — SQLAlchemy ORM schema (`urls`, `verdicts`, `lists`, `reports`, `model_versions`)
- `phishing_checker/db.py` — SQLite engine and transactional session helpers
- `phishing_checker/features.py` — URL normalization and lexical, brand-lookalike, and TLD feature extraction
- `phishing_checker/collector.py` — Public feed collector for OpenPhish, PhishTank, and Tranco/Umbrella top-sites
- `phishing_checker/train.py` — Model training, evaluation, and `model_versions` registration
- `phishing_checker/api.py` — Minimal FastAPI service (`/health`, `/verdict`, `/report`)
- `scripts/collect_data.py` — CLI to collect phishing and benign URLs into SQLite
- `scripts/import_phiusiil.py` — CLI to import the PhiUSIIL CSV dataset into SQLite
- `scripts/train_baseline.py` — CLI to train and register the active model
- `artifacts/model-v1.0.0.joblib` — Pre-trained model artifact (auto-registered on first startup)
- `tests/test_pipeline.py` — Automated tests for normalization, database state, and API verdicts

## Install & Run (Clean Machine)

### 1. Clone and install dependencies

```bash
git clone https://github.com/AdithyaND12/Phishing-url-browser-extention-.git
cd Phishing-url-browser-extention-
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Run tests

```bash
python3 -m pytest tests/test_pipeline.py -v
```

### 3. Start the minimal API server

On first startup, the API automatically initializes `data/phishing_checker.db` and registers the bundled `artifacts/model-v1.0.0.joblib` model:

```bash
uvicorn phishing_checker.api:app --host 127.0.0.1 --port 8000
```

### 4. Query a verdict

```bash
curl -s -X POST http://127.0.0.1:8000/verdict \
  -H "Content-Type: application/json" \
  -d '{"url": "http://secure-login-verify-account-1234.xyz/paypal/signin"}'
```

## Optional: Collect Fresh Feeds & Retrain

```bash
# Collect phishing URLs (OpenPhish, PhishTank) and benign URLs (Tranco/Umbrella)
python3 scripts/collect_data.py --phish-limit 2000 --benign-limit 3000

# Train and register a new active model version
python3 scripts/train_baseline.py
```
