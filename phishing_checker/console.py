"""Admin Console HTML routes for verdict history, lists, staff reports, and model versions."""

import json
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import desc, func, select

from phishing_checker.cache import verdict_cache
from phishing_checker.db import get_session, init_db
from phishing_checker.features import normalize_list_pattern
from phishing_checker.models import ListEntry, ModelVersion, Report, URLRecord, Verdict
from phishing_checker.security import require_admin
from phishing_checker.train import activate_model, ensure_default_model, train_and_register

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

router = APIRouter(prefix="/console", tags=["console"], dependencies=[Depends(require_admin)])


def _fmt_dt(dt) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S") if dt else ""


@router.get("", response_class=HTMLResponse)
def console_history(
    request: Request,
    verdict: Optional[str] = Query(default=None),
    q: str = Query(default=""),
    msg: Optional[str] = Query(default=None),
) -> HTMLResponse:
    ensure_default_model()
    with get_session() as session:
        total_verdicts = session.scalar(select(func.count(Verdict.id))) or 0
        phishing_count = session.scalar(select(func.count(Verdict.id)).where(Verdict.verdict == "phishing")) or 0
        benign_count = session.scalar(select(func.count(Verdict.id)).where(Verdict.verdict == "benign")) or 0
        open_reports = session.scalar(select(func.count(Report.id)).where(Report.status == "open")) or 0
        active_mv = session.scalar(select(ModelVersion).where(ModelVersion.is_active.is_(True)))

        top_domains = session.execute(
            select(URLRecord.domain, func.count(Verdict.id).label("hits"))
            .join(Verdict, Verdict.url_id == URLRecord.id)
            .where(Verdict.verdict == "phishing")
            .group_by(URLRecord.domain)
            .order_by(desc("hits"))
            .limit(10)
        ).all()

        stmt = (
            select(Verdict, URLRecord.url)
            .join(URLRecord, Verdict.url_id == URLRecord.id)
            .order_by(Verdict.id.desc())
        )
        if verdict in ("phishing", "benign"):
            stmt = stmt.where(Verdict.verdict == verdict)
        if q.strip():
            like_q = f"%{q.strip()}%"
            stmt = stmt.where(URLRecord.url.ilike(like_q) | URLRecord.domain.ilike(like_q))

        rows = session.execute(stmt.limit(100)).all()
        verdicts_out = []
        for v, url_str in rows:
            reasons = []
            if v.explanation_json:
                try:
                    reasons = json.loads(v.explanation_json).get("reasons", [])
                except Exception:
                    reasons = []
            verdicts_out.append(
                {
                    "id": v.id,
                    "created_at": _fmt_dt(v.created_at),
                    "url": url_str,
                    "verdict": v.verdict,
                    "score": v.score,
                    "decision_source": v.decision_source,
                    "reasons": reasons,
                }
            )

    return templates.TemplateResponse(
        request,
        "history.html",
        {
            "title": "Overview & History",
            "active_tab": "history",
            "message": msg,
            "verdict_filter": verdict or "",
            "q": q,
            "stats": {
                "total_verdicts": total_verdicts,
                "phishing_count": phishing_count,
                "benign_count": benign_count,
                "open_reports": open_reports,
                "active_model": active_mv.version if active_mv else "None",
            },
            "top_domains": [(d, h) for d, h in top_domains],
            "verdicts": verdicts_out,
        },
    )


@router.get("/lists", response_class=HTMLResponse)
def console_lists(
    request: Request,
    list_type: Optional[str] = Query(default=None),
    q: str = Query(default=""),
    msg: Optional[str] = Query(default=None),
) -> HTMLResponse:
    init_db()
    with get_session() as session:
        stmt = select(ListEntry).where(ListEntry.is_active.is_(True)).order_by(ListEntry.id.desc())
        if list_type in ("allowlist", "blocklist"):
            stmt = stmt.where(ListEntry.list_type == list_type)
        if q.strip():
            stmt = stmt.where(ListEntry.pattern.ilike(f"%{q.strip()}%"))
        entries = session.scalars(stmt.limit(200)).all()

    return templates.TemplateResponse(
        request,
        "lists.html",
        {
            "title": "Allow & Block Lists",
            "active_tab": "lists",
            "message": msg,
            "list_type": list_type or "",
            "q": q,
            "entries": entries,
        },
    )


@router.post("/lists/add")
def console_lists_add(
    list_type: str = Form(...),
    pattern: str = Form(...),
    reason: str = Form(default=""),
) -> RedirectResponse:
    init_db()
    try:
        norm_pattern = normalize_list_pattern(pattern)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    with get_session() as session:
        session.add(
            ListEntry(
                list_type=list_type if list_type in ("allowlist", "blocklist") else "allowlist",
                pattern=norm_pattern,
                source="admin-console",
                reason=reason.strip() or None,
                is_active=True,
            )
        )
    verdict_cache.invalidate()
    return RedirectResponse(url=f"/console/lists?msg=Added+{norm_pattern}+to+{list_type}", status_code=303)


@router.post("/lists/{entry_id}/delete")
def console_lists_delete(entry_id: int) -> RedirectResponse:
    init_db()
    with get_session() as session:
        entry = session.get(ListEntry, entry_id)
        if entry is not None:
            entry.is_active = False
    verdict_cache.invalidate()
    return RedirectResponse(url="/console/lists?msg=Rule+removed", status_code=303)


@router.get("/reports", response_class=HTMLResponse)
def console_reports(request: Request, msg: Optional[str] = Query(default=None)) -> HTMLResponse:
    init_db()
    with get_session() as session:
        rows = session.execute(
            select(Report, URLRecord.url)
            .join(URLRecord, Report.url_id == URLRecord.id)
            .order_by(Report.id.desc())
            .limit(200)
        ).all()
        reports_out = [
            {
                "id": r.id,
                "created_at": _fmt_dt(r.created_at),
                "url": url_str,
                "reported_label": r.reported_label,
                "reporter": r.reporter,
                "notes": r.notes,
                "status": r.status,
            }
            for r, url_str in rows
        ]

    return templates.TemplateResponse(
        request,
        "reports.html",
        {
            "title": "Staff Reports",
            "active_tab": "reports",
            "message": msg,
            "reports": reports_out,
        },
    )


@router.post("/reports/{report_id}/resolve")
def console_reports_resolve(report_id: int, action: str = Form(...)) -> RedirectResponse:
    init_db()
    with get_session() as session:
        report = session.get(Report, report_id)
        if report is not None:
            url_rec = session.get(URLRecord, report.url_id)
            if action == "allowlist" and url_rec is not None:
                session.add(
                    ListEntry(
                        url_id=url_rec.id,
                        list_type="allowlist",
                        pattern=url_rec.domain,
                        source="staff-report",
                        reason=f"Resolved from report #{report.id}",
                        is_active=True,
                    )
                )
            elif action == "blocklist" and url_rec is not None:
                session.add(
                    ListEntry(
                        url_id=url_rec.id,
                        list_type="blocklist",
                        pattern=url_rec.normalized_url,
                        source="staff-report",
                        reason=f"Resolved from report #{report.id}",
                        is_active=True,
                    )
                )
            report.status = "resolved"
    verdict_cache.invalidate()
    return RedirectResponse(url=f"/console/reports?msg=Report+%23{report_id}+resolved+({action})", status_code=303)


@router.get("/models", response_class=HTMLResponse)
def console_models(request: Request, msg: Optional[str] = Query(default=None)) -> HTMLResponse:
    ensure_default_model()
    with get_session() as session:
        rows = session.scalars(select(ModelVersion).order_by(ModelVersion.id.desc())).all()
        models_out = []
        for m in rows:
            metrics = {}
            if m.metrics_json:
                try:
                    metrics = json.loads(m.metrics_json)
                except Exception:
                    metrics = {}
            models_out.append(
                {
                    "id": m.id,
                    "version": m.version,
                    "algorithm": m.algorithm,
                    "is_active": m.is_active,
                    "created_at": _fmt_dt(m.created_at),
                    "metrics": metrics,
                }
            )

    return templates.TemplateResponse(
        request,
        "models.html",
        {
            "title": "Models & Metrics",
            "active_tab": "models",
            "message": msg,
            "models": models_out,
        },
    )


@router.post("/models/retrain")
def console_models_retrain() -> RedirectResponse:
    try:
        res = train_and_register(version_prefix="v1.0.0", activate=False)
        msg = f"Trained+candidate+{res['version']}+(F1={res['metrics']['f1']})"
    except Exception as exc:
        msg = f"Retrain+failed:+{exc}"
    return RedirectResponse(url=f"/console/models?msg={msg}", status_code=303)


@router.post("/models/activate")
def console_models_activate(version: str = Form(...)) -> RedirectResponse:
    activate_model(version)
    verdict_cache.invalidate()
    return RedirectResponse(url=f"/console/models?msg=Activated+{version}", status_code=303)
