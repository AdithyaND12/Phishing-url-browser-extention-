"""FastAPI service for phishing URL verdicts, plain-English explanations, list overrides, and caching."""

import json
from functools import lru_cache
from typing import Optional

import joblib
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select

from phishing_checker.cache import verdict_cache
from phishing_checker.config import MAX_URL_LENGTH, PHISHING_THRESHOLD
from phishing_checker.console import router as console_router
from phishing_checker.db import get_session, init_db
from phishing_checker.features import (
    analyze_url,
    compute_lexical_contributions,
    explain_url_verdict,
    normalize_list_pattern,
    normalize_url,
    validate_url,
)
from phishing_checker.models import ListEntry, ModelVersion, Report, URLRecord, Verdict, utcnow
from phishing_checker.security import enforce_request_security
from phishing_checker.train import ensure_default_model

app = FastAPI(title="Phishing Link Checker API", version="1.0.1")
app.include_router(console_router)


@app.middleware("http")
async def security_middleware(request, call_next):
    try:
        enforce_request_security(request)
    except HTTPException as exc:
        from fastapi.responses import JSONResponse

        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers=exc.headers,
        )
    return await call_next(request)


@app.get("/", include_in_schema=False)
def root_redirect() -> RedirectResponse:
    return RedirectResponse(url="/console", status_code=302)


class VerdictRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=MAX_URL_LENGTH, description="URL to evaluate for phishing risk.")

    @field_validator("url")
    @classmethod
    def valid_http_url(cls, value: str) -> str:
        validate_url(value)
        return value


class VerdictResponse(BaseModel):
    url: str
    normalized_url: str
    domain: str
    verdict: str
    score: float
    decision_source: str
    reasons: list[str]
    cached: bool = False
    model_version: Optional[str] = None
    verdict_id: int


class ReportRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=MAX_URL_LENGTH)
    reported_label: str = Field(..., pattern="^(phishing|benign)$")
    reporter: str = Field(default="anonymous", max_length=128)
    notes: Optional[str] = Field(default=None, max_length=4000)

    @field_validator("url")
    @classmethod
    def valid_http_url(cls, value: str) -> str:
        validate_url(value)
        return value


class ListEntryCreate(BaseModel):
    list_type: str = Field(..., pattern="^(allowlist|blocklist)$")
    pattern: str = Field(..., min_length=3, max_length=MAX_URL_LENGTH)
    source: str = Field(default="admin", max_length=64)
    reason: Optional[str] = Field(default=None, max_length=1000)

    @field_validator("pattern")
    @classmethod
    def valid_pattern(cls, value: str) -> str:
        normalize_list_pattern(value)
        return value


class ListEntryOut(BaseModel):
    id: int
    list_type: str
    pattern: str
    source: str
    reason: Optional[str] = None
    is_active: bool


@lru_cache(maxsize=4)
def _load_model(artifact_path: str):
    return joblib.load(artifact_path)


def _domain_candidates(domain: str) -> list[str]:
    """Return domain and parent domains (e.g. 'a.b.example.com' -> ['a.b.example.com', 'b.example.com', 'example.com'])."""
    parts = [p for p in domain.split(".") if p]
    if len(parts) < 2:
        return [domain] if domain else []
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]


def _find_list_override(session, normalized: str, domain: str) -> Optional[ListEntry]:
    """Return matching active list entry with precedence: blocklist > allowlist."""
    patterns = [normalized] + _domain_candidates(domain)
    matches = session.scalars(
        select(ListEntry).where(
            ListEntry.is_active.is_(True),
            ListEntry.pattern.in_(patterns),
        )
    ).all()
    if not matches:
        return None
    for entry in matches:
        if entry.list_type == "blocklist":
            return entry
    return matches[0]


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
    try:
        validate_url(raw_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    ensure_default_model()
    analysis = analyze_url(raw_url)
    normalized = analysis.normalized_url
    domain = analysis.domain
    if not domain or "." not in domain:
        raise HTTPException(status_code=400, detail="Invalid URL: missing valid domain.")

    cached_payload = verdict_cache.get(normalized)
    if cached_payload is not None:
        cached_payload["url"] = raw_url
        cached_payload["cached"] = True
        return VerdictResponse(**cached_payload)

    with get_session() as session:
        url_record = _get_or_create_url(session, raw_url)
        list_hit = _find_list_override(session, normalized, domain)
        active_model = session.scalar(select(ModelVersion).where(ModelVersion.is_active.is_(True)))

        if list_hit is not None:
            is_block = list_hit.list_type == "blocklist"
            verdict_str = "phishing" if is_block else "benign"
            score = 1.0 if is_block else 0.0
            decision_source = list_hit.list_type
            model_version_id = active_model.id if active_model else None
            model_version_name = active_model.version if active_model else None
            reasons = explain_url_verdict(
                analysis,
                verdict=verdict_str,
                score=score,
                decision_source=decision_source,
                list_source=list_hit.source,
            )
            explanation = {
                "reasons": reasons,
                "list_source": list_hit.source,
                "pattern": list_hit.pattern,
            }
        else:
            if active_model is None:
                raise HTTPException(
                    status_code=503,
                    detail="No active model version found. Run scripts/train_baseline.py first.",
                )
            pipeline = _load_model(active_model.artifact_path)
            prob_phish = float(pipeline.predict_proba([normalized])[0][1])
            verdict_str = "phishing" if prob_phish >= PHISHING_THRESHOLD else "benign"
            score = round(prob_phish, 6)
            decision_source = "model"
            model_version_id = active_model.id
            model_version_name = active_model.version
            contributions = compute_lexical_contributions(pipeline, normalized, prob_phish)
            reasons = explain_url_verdict(
                analysis,
                verdict=verdict_str,
                score=score,
                decision_source=decision_source,
            )
            explanation = {
                "reasons": reasons,
                "top_contributions": dict(list(contributions.items())[:6]),
            }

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

        response_data = {
            "url": raw_url,
            "normalized_url": normalized,
            "domain": domain,
            "verdict": verdict_str,
            "score": score,
            "decision_source": decision_source,
            "reasons": reasons,
            "cached": False,
            "model_version": model_version_name,
            "verdict_id": verdict_row.id,
        }
        verdict_cache.set(normalized, response_data)
        return VerdictResponse(**response_data)


@app.get("/health")
def health() -> dict[str, str]:
    init_db()
    return {"status": "ok"}


@app.post("/verdict", response_model=VerdictResponse)
def post_verdict(payload: VerdictRequest) -> VerdictResponse:
    return _evaluate_url(payload.url)


@app.get("/verdict", response_model=VerdictResponse)
def get_verdict(url: str = Query(..., min_length=3, max_length=MAX_URL_LENGTH)) -> VerdictResponse:
    return _evaluate_url(url)


@app.get("/lists", response_model=list[ListEntryOut])
def get_lists(
    list_type: Optional[str] = Query(default=None, pattern="^(allowlist|blocklist)$"),
    limit: int = Query(default=100, ge=1, le=1000),
) -> list[ListEntryOut]:
    init_db()
    with get_session() as session:
        stmt = select(ListEntry).where(ListEntry.is_active.is_(True))
        if list_type:
            stmt = stmt.where(ListEntry.list_type == list_type)
        rows = session.scalars(stmt.order_by(ListEntry.id.desc()).limit(limit)).all()
        return [
            ListEntryOut(
                id=r.id,
                list_type=r.list_type,
                pattern=r.pattern,
                source=r.source,
                reason=r.reason,
                is_active=r.is_active,
            )
            for r in rows
        ]


@app.post("/lists", response_model=ListEntryOut)
def add_list_entry(payload: ListEntryCreate) -> ListEntryOut:
    init_db()
    pattern = normalize_list_pattern(payload.pattern)

    with get_session() as session:
        entry = ListEntry(
            list_type=payload.list_type,
            pattern=pattern,
            source=payload.source,
            reason=payload.reason,
            is_active=True,
        )
        session.add(entry)
        session.flush()
        verdict_cache.invalidate()
        return ListEntryOut(
            id=entry.id,
            list_type=entry.list_type,
            pattern=entry.pattern,
            source=entry.source,
            reason=entry.reason,
            is_active=entry.is_active,
        )


@app.delete("/lists/{entry_id}")
def delete_list_entry(entry_id: int) -> dict:
    init_db()
    with get_session() as session:
        entry = session.get(ListEntry, entry_id)
        if entry is None:
            raise HTTPException(status_code=404, detail="List entry not found.")
        entry.is_active = False
        verdict_cache.invalidate()
        return {"deleted": True, "id": entry_id}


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
