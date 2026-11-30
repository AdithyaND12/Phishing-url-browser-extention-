"""Minimal FastAPI service to serve phishing URL verdicts and record them in SQLite."""

import json
from functools import lru_cache
from typing import Optional

import joblib
from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select

from phishing_checker.db import get_session, init_db
from phishing_checker.features import LEXICAL_FEATURE_NAMES, extract_lexical_features, normalize_url
from phishing_checker.models import ListEntry, ModelVersion, Report, URLRecord, Verdict, utcnow
from phishing_checker.train import ensure_default_model

app = FastAPI(title="Phishing Link Checker API", version="0.1.0")


class VerdictRequest(BaseModel):
    url: str = Field(..., min_length=3, description="URL to evaluate for phishing risk.")


class VerdictResponse(BaseModel):
    url: str
    normalized_url: str
    domain: str
    verdict: str
    score: float
    decision_source: str
    model_version: Optional[str] = None
    verdict_id: int


class ReportRequest(BaseModel):
    url: str = Field(..., min_length=3)
    reported_label: str = Field(..., pattern="^(phishing|benign)$")
    reporter: str = Field(default="anonymous")
    notes: Optional[str] = None


@lru_cache(maxsize=4)
def _load_model(artifact_path: str):
    return joblib.load(artifact_path)


def _get_or_create_url(session, raw_url: str) -> URLRecord:
    normalized, domain = normalize_url(raw_url)
    record = session.scalar(select(URLRecord).where(URLRecord.url == normalized))
    if record is None:
        record = URLRecord(
            url=normalized,
            normalized_url=normalized,
            domain=domain,
            label="unknown",
            source="api",
        )
        session.add(record)
        session.flush()
    else:
        record.last_seen_at = utcnow()
    return record


def _evaluate_url(raw_url: str) -> VerdictResponse:
    ensure_default_model()
    normalized, domain = normalize_url(raw_url)
    if not domain or "." not in domain:
        raise HTTPException(status_code=400, detail="Invalid URL: missing valid domain.")

    with get_session() as session:
        url_record = _get_or_create_url(session, raw_url)

        # Check active blocklist / allowlist first
        list_hit = session.scalar(
            select(ListEntry).where(
                ListEntry.is_active.is_(True),
                ListEntry.pattern.in_([normalized, domain]),
            )
        )

        active_model = session.scalar(select(ModelVersion).where(ModelVersion.is_active.is_(True)))

        if list_hit is not None:
            is_block = list_hit.list_type == "blocklist"
            verdict_str = "phishing" if is_block else "benign"
            score = 1.0 if is_block else 0.0
            decision_source = list_hit.list_type
            model_version_id = active_model.id if active_model else None
            model_version_name = active_model.version if active_model else None
            explanation = {"list_source": list_hit.source, "pattern": list_hit.pattern}
        else:
            if active_model is None:
                raise HTTPException(
                    status_code=503,
                    detail="No active model version found. Run scripts/train_baseline.py first.",
                )
            pipeline = _load_model(active_model.artifact_path)
            prob_phish = float(pipeline.predict_proba([normalized])[0][1])
            verdict_str = "phishing" if prob_phish >= 0.5 else "benign"
            score = round(prob_phish, 6)
            decision_source = "model"
            model_version_id = active_model.id
            model_version_name = active_model.version
            lex_vals = extract_lexical_features(normalized)
            explanation = dict(zip(LEXICAL_FEATURE_NAMES, lex_vals))

        verdict_row = Verdict(
            url_id=url_record.id,
            model_version_id=model_version_id,
            verdict=verdict_str,
            score=score,
            decision_source=decision_source,
            explanation_json=json.dumps(explanation),
        )
        session.add(verdict_row)
        session.flush()

        return VerdictResponse(
            url=raw_url,
            normalized_url=normalized,
            domain=domain,
            verdict=verdict_str,
            score=score,
            decision_source=decision_source,
            model_version=model_version_name,
            verdict_id=verdict_row.id,
        )


@app.get("/health")
def health() -> dict[str, str]:
    init_db()
    return {"status": "ok"}


@app.post("/verdict", response_model=VerdictResponse)
def post_verdict(payload: VerdictRequest) -> VerdictResponse:
    return _evaluate_url(payload.url)


@app.get("/verdict", response_model=VerdictResponse)
def get_verdict(url: str = Query(..., min_length=3)) -> VerdictResponse:
    return _evaluate_url(url)


@app.post("/report")
def submit_report(payload: ReportRequest) -> dict:
    init_db()
    with get_session() as session:
        url_record = _get_or_create_url(session, payload.url)
        report = Report(
            url_id=url_record.id,
            reported_label=payload.reported_label,
            reporter=payload.reporter,
            notes=payload.notes,
        )
        session.add(report)
        session.flush()
        return {"report_id": report.id, "url_id": url_record.id, "status": report.status}

