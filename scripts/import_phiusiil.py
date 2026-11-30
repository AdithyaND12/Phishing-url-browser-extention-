"""Import the PhiUSIIL_Phishing_URL_Dataset.csv into the urls table."""

import csv
import sys
from pathlib import Path

from sqlalchemy import insert, select

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishing_checker.config import DATA_DIR
from phishing_checker.db import get_session, init_db
from phishing_checker.features import normalize_url
from phishing_checker.models import URLRecord, utcnow

DEFAULT_CSV = DATA_DIR / "PhiUSIIL_Phishing_URL_Dataset.csv"
BATCH_SIZE = 10000


def import_phiusiil(csv_path: Path = DEFAULT_CSV) -> dict[str, int]:
    """Stream PhiUSIIL CSV and bulk-insert new URLs into the urls table.

    In PhiUSIIL, label == '1' is legitimate (benign) and label == '0' is phishing.
    """
    if not csv_path.exists():
        raise FileNotFoundError(f"Dataset not found: {csv_path}")

    init_db()
    with get_session() as session:
        existing_urls = set(session.scalars(select(URLRecord.url)).all())

    now = utcnow()
    to_insert: list[dict] = []
    seen = set(existing_urls)
    total_rows = 0
    phishing_added = 0
    benign_added = 0
    skipped = 0

    with open(csv_path, newline="", encoding="utf-8", errors="ignore") as f:
        reader = csv.DictReader(f)
        for row in reader:
            total_rows += 1
            raw_url = (row.get("URL") or "").strip()
            raw_label = (row.get("label") or "").strip()
            if not raw_url or raw_label not in ("0", "1"):
                skipped += 1
                continue

            try:
                normalized, domain = normalize_url(raw_url)
            except Exception:
                skipped += 1
                continue

            if not domain or "." not in domain or normalized in seen:
                skipped += 1
                continue

            seen.add(normalized)
            label = "benign" if raw_label == "1" else "phishing"
            if label == "phishing":
                phishing_added += 1
            else:
                benign_added += 1

            to_insert.append(
                {
                    "url": normalized,
                    "normalized_url": normalized,
                    "domain": domain,
                    "label": label,
                    "source": "phiusiil",
                    "first_seen_at": now,
                    "last_seen_at": now,
                }
            )

    inserted = 0
    with get_session() as session:
        for i in range(0, len(to_insert), BATCH_SIZE):
            batch = to_insert[i : i + BATCH_SIZE]
            session.execute(insert(URLRecord), batch)
            inserted += len(batch)

    return {
        "total_csv_rows": total_rows,
        "inserted": inserted,
        "phishing_added": phishing_added,
        "benign_added": benign_added,
        "skipped_or_duplicate": skipped,
    }


if __name__ == "__main__":
    import json

    csv_arg = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_CSV
    summary = import_phiusiil(csv_arg)
    print(json.dumps(summary, indent=2))
