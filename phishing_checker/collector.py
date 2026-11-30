"""Collect phishing URLs (OpenPhish, PhishTank) and benign URLs (Tranco / Umbrella top-sites)."""

import csv
import io
import zipfile
from typing import Iterable

import requests
from sqlalchemy import select
from sqlalchemy.orm import Session

from phishing_checker.config import (
    OPENPHISH_FEED_URL,
    PHISHTANK_CSV_URL,
    TRANCO_LIST_URL,
    UMBRELLA_TOP_1M_URL,
)
from phishing_checker.db import get_session, init_db
from phishing_checker.features import normalize_url
from phishing_checker.models import ListEntry, URLRecord, utcnow

USER_AGENT = "PhishingLinkChecker/0.1 (+research-baseline)"
REQUEST_TIMEOUT = 30


def fetch_openphish(limit: int = 2000) -> list[str]:
    """Fetch active phishing URLs from OpenPhish public feed."""
    resp = requests.get(
        OPENPHISH_FEED_URL,
        headers={"User-Agent": USER_AGENT},
        timeout=REQUEST_TIMEOUT,
    )
    resp.raise_for_status()
    urls = [line.strip() for line in resp.text.splitlines() if line.strip().startswith(("http://", "https://"))]
    return urls[:limit]


def fetch_phishtank(limit: int = 2000) -> list[str]:
    """Fetch verified online phishing URLs from PhishTank public CSV feed."""
    resp = requests.get(
        PHISHTANK_CSV_URL,
        headers={"User-Agent": USER_AGENT},
        timeout=REQUEST_TIMEOUT,
    )
    resp.raise_for_status()
    reader = csv.DictReader(io.StringIO(resp.text))
    urls: list[str] = []
    for row in reader:
        url = (row.get("url") or "").strip()
        if url.startswith(("http://", "https://")):
            urls.append(url)
            if len(urls) >= limit:
                break
    return urls


def _parse_top_sites_zip(content: bytes, limit: int) -> list[str]:
    """Parse rank,domain CSV inside a top-1M zip archive into https:// URLs."""
    urls: list[str] = []
    with zipfile.ZipFile(io.BytesIO(content)) as zf:
        csv_name = zf.namelist()[0]
        with zf.open(csv_name) as f:
            text_stream = io.TextIOWrapper(f, encoding="utf-8", errors="ignore")
            reader = csv.reader(text_stream)
            for row in reader:
                if len(row) < 2:
                    continue
                domain = row[1].strip().lower()
                if domain and "." in domain:
                    urls.append(f"https://{domain}/")
                    if len(urls) >= limit:
                        break
    return urls


def fetch_benign_top_sites(limit: int = 3000) -> tuple[list[str], str]:
    """Fetch benign URLs from Tranco top-1M list, falling back to Cisco Umbrella top-1M."""
    for source_name, feed_url in (("tranco", TRANCO_LIST_URL), ("umbrella", UMBRELLA_TOP_1M_URL)):
        try:
            resp = requests.get(
                feed_url,
                headers={"User-Agent": USER_AGENT},
                timeout=REQUEST_TIMEOUT,
            )
            resp.raise_for_status()
            urls = _parse_top_sites_zip(resp.content, limit=limit)
            if urls:
                return urls, source_name
        except Exception as exc:
            print(f"[collector] Warning: failed to fetch {source_name} ({feed_url}): {exc}")
    raise RuntimeError("Failed to fetch benign URLs from both Tranco and Umbrella top-sites lists.")


def upsert_urls(
    session: Session,
    raw_urls: Iterable[str],
    label: str,
    source: str,
    add_to_list_type: str | None = None,
) -> tuple[int, int]:
    """Insert new URLs or update last_seen_at for existing ones. Returns (inserted, updated)."""
    inserted = 0
    updated = 0
    seen_in_batch: set[str] = set()

    for raw in raw_urls:
        try:
            normalized, domain = normalize_url(raw)
        except Exception:
            continue
        if not domain or "." not in domain:
            continue
        if normalized in seen_in_batch:
            continue
        seen_in_batch.add(normalized)

        existing = session.scalar(select(URLRecord).where(URLRecord.url == normalized))
        if existing is None:
            record = URLRecord(
                url=normalized,
                normalized_url=normalized,
                domain=domain,
                label=label,
                source=source,
            )
            session.add(record)
            session.flush()
            inserted += 1

            if add_to_list_type:
                pattern = domain if add_to_list_type == "allowlist" else normalized
                session.add(
                    ListEntry(
                        url_id=record.id,
                        list_type=add_to_list_type,
                        pattern=pattern,
                        source=source,
                        reason=f"Imported from {source}",
                    )
                )
        else:
            existing.last_seen_at = utcnow()
            if existing.label == "unknown":
                existing.label = label
                existing.source = source
            updated += 1

    return inserted, updated


def collect_all(phish_limit: int = 2000, benign_limit: int = 3000) -> dict[str, dict[str, int]]:
    """Run full collection from OpenPhish, PhishTank, and a public top-sites list."""
    init_db()
    summary: dict[str, dict[str, int]] = {}

    openphish_urls: list[str] = []
    try:
        openphish_urls = fetch_openphish(limit=phish_limit)
        print(f"[collector] Fetched {len(openphish_urls)} URLs from OpenPhish.")
    except Exception as exc:
        print(f"[collector] Warning: OpenPhish fetch failed: {exc}")

    phishtank_urls: list[str] = []
    try:
        phishtank_urls = fetch_phishtank(limit=phish_limit)
        print(f"[collector] Fetched {len(phishtank_urls)} URLs from PhishTank.")
    except Exception as exc:
        print(f"[collector] Warning: PhishTank fetch failed: {exc}")

    benign_urls, benign_source = fetch_benign_top_sites(limit=benign_limit)
    print(f"[collector] Fetched {len(benign_urls)} URLs from {benign_source}.")

    with get_session() as session:
        if openphish_urls:
            ins, upd = upsert_urls(session, openphish_urls, label="phishing", source="openphish", add_to_list_type="blocklist")
            summary["openphish"] = {"fetched": len(openphish_urls), "inserted": ins, "updated": upd}
        if phishtank_urls:
            ins, upd = upsert_urls(session, phishtank_urls, label="phishing", source="phishtank", add_to_list_type="blocklist")
            summary["phishtank"] = {"fetched": len(phishtank_urls), "inserted": ins, "updated": upd}
        ins, upd = upsert_urls(session, benign_urls, label="benign", source=benign_source, add_to_list_type="allowlist")
        summary[benign_source] = {"fetched": len(benign_urls), "inserted": ins, "updated": upd}

    return summary

