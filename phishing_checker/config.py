"""Configuration constants and environment settings for the Phishing Link Checker."""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("PHISHING_DATA_DIR", str(BASE_DIR / "data")))
ARTIFACTS_DIR = Path(os.getenv("PHISHING_ARTIFACTS_DIR", str(BASE_DIR / "artifacts")))
DB_PATH = DATA_DIR / "phishing_checker.db"
DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{DB_PATH}")

# Security & serving settings
API_KEY = os.getenv("PHISHING_API_KEY", "dev-local-api-key-change-me")
ADMIN_PASSWORD = os.getenv("PHISHING_ADMIN_PASSWORD", "")
RATE_LIMIT_PER_MIN = int(os.getenv("PHISHING_RATE_LIMIT_PER_MIN", "120"))
CACHE_TTL_SECONDS = int(os.getenv("PHISHING_CACHE_TTL_SECONDS", "300"))
PHISHING_THRESHOLD = float(os.getenv("PHISHING_THRESHOLD", "0.60"))
SUSPICIOUS_THRESHOLD = float(os.getenv("PHISHING_SUSPICIOUS_THRESHOLD", "0.40"))
MAX_URL_LENGTH = 2048

DEFAULT_MODEL_PATH = ARTIFACTS_DIR / "model-v1.0.0.joblib"

# Public feeds
OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
PHISHTANK_CSV_URL = "https://data.phishtank.com/data/online-valid.csv"
TRANCO_LIST_URL = "https://tranco-list.eu/top-1m.csv.zip"
UMBRELLA_TOP_1M_URL = "http://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"
