"""FastAPI application: the local HTTP API used by the React frontend.

Run (from the ``backend`` folder):
    uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
"""
from __future__ import annotations

import logging
from typing import Any, Optional

from fastapi import FastAPI, File, Form, HTTPException, Query, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__, alerts as alert_store
from . import analytics, config, db, pipeline, repository, reporting
from .detection import RULES, config_from_dict
from .ingestion import IngestError, validate_upload

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

app = FastAPI(title="SentinelLogs API", version=__version__, docs_url="/api/docs", openapi_url="/api/openapi.json")
app.add_middleware(
    CORSMiddleware, allow_origins=config.CORS_ORIGINS, allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"], allow_headers=["*"])


# ------------------------------------------------------------------ helpers --
def _ingest_http(exc: IngestError) -> HTTPException:
    return HTTPException(status_code=exc.status_code, detail=str(exc))


def _require_dataset(conn, dataset_id: Optional[int]) -> int:
    resolved = repository.resolve_dataset_id(conn, dataset_id)
    if resolved is None:
        raise HTTPException(404, "No dataset found. Upload a log file or load a sample dataset first.")
    return resolved


def _pdf(content: bytes, filename: str) -> Response:
    return Response(content=content, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"})


class AlertPatch(BaseModel):
    status: Optional[str] = Field(default=None, description="new | investigating | resolved | false_positive")
    notes: Optional[str] = Field(default=None, max_length=alert_store.MAX_NOTES)


class RunDetection(BaseModel):
    dataset_id: Optional[int] = None


# ------------------------------------------------------------------- system --
@app.get("/api/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "app": config.APP_NAME, "version": __version__,
            "max_upload_mb": config.max_upload_bytes() // 1_048_576, "local_only": True}


# ----------------------------------------------------------------- datasets --
@app.get("/api/samples")
def samples() -> list[dict]:
    with db.session() as conn:
        return pipeline.list_samples(conn)


@app.post("/api/samples/{key}/load")
def load_sample(key: str) -> dict:
    try:
        with db.session() as conn:
            return pipeline.load_sample(conn, key)
    except IngestError as exc:
        raise _ingest_http(exc) from exc


@app.get("/api/datasets")
def datasets() -> list[dict]:
    with db.session() as conn:
        out = repository.list_datasets(conn)
    for d in out:
        d["is_sample"] = d["source"] == "sample"
    return out


@app.post("/api/datasets/upload")
async def upload(file: UploadFile = File(...), name: Optional[str] = Form(default=None)) -> dict:
    limit = config.max_upload_bytes()
    data = await file.read(limit + 1)  # never read more than limit+1 bytes into memory
    try:
        validate_upload(file.filename, len(data))
        with db.session() as conn:
            return pipeline.ingest_bytes(conn, filename=file.filename, data=data,
                                         name=(name or "").strip()[:120] or None, source="upload")
    except IngestError as exc:
        raise _ingest_http(exc) from exc


@app.delete("/api/datasets/{dataset_id}")
def delete_dataset(dataset_id: int) -> dict:
    with db.session() as conn:
        if not repository.delete_dataset(conn, dataset_id):
            raise HTTPException(404, "Dataset not found.")
    return {"deleted": dataset_id}


# ------------------------------------------------------------------- events --
@app.get("/api/events")
def events(dataset_id: Optional[int] = None, q: Optional[str] = Query(default=None, max_length=200),
           event_id: Optional[int] = None, username: Optional[str] = Query(default=None, max_length=100),
           source_ip: Optional[str] = Query(default=None, max_length=64), hostname: Optional[str] = Query(default=None, max_length=100),
           event_type: Optional[str] = Query(default=None, max_length=100), severity: Optional[str] = None,
           date_from: Optional[str] = Query(default=None, max_length=40), date_to: Optional[str] = Query(default=None, max_length=40),
           page: int = Query(default=1, ge=1), page_size: int = Query(default=50, ge=1, le=200),
           sort: str = "ts", order: str = "desc") -> dict:
    with db.session() as conn:
        ds = repository.resolve_dataset_id(conn, dataset_id)
        if ds is None:
            return {"items": [], "total": 0, "page": 1, "page_size": page_size, "pages": 1}
        filters = {"q": q, "event_id": event_id, "username": username, "source_ip": source_ip, "hostname": hostname,
                   "event_type": event_type, "severity": severity if severity in ("info", "low", "medium", "high") else None,
                   "date_from": date_from, "date_to": date_to}
        return repository.query_events(conn, ds, filters, page, page_size, sort, order)


@app.get("/api/events/facets")
def facets(dataset_id: Optional[int] = None) -> dict:
    with db.session() as conn:
        ds = repository.resolve_dataset_id(conn, dataset_id)
        if ds is None:
            return {"event_ids": [], "event_types": [], "hostnames": [], "time_range": {"first": None, "last": None}}
        return repository.event_facets(conn, ds)


@app.get("/api/events/{event_pk}")
def event_detail(event_pk: int) -> dict:
    with db.session() as conn:
        ev = repository.get_event(conn, event_pk)
    if ev is None:
        raise HTTPException(404, "Event not found.")
    return ev


# ---------------------------------------------------------------- detection --
@app.post("/api/detection/run")
def run_detection(body: RunDetection) -> dict:
    with db.session() as conn:
        ds = _require_dataset(conn, body.dataset_id)
        return pipeline.run_detection_for_dataset(conn, ds)


@app.get("/api/rules")
def rules() -> dict:
    with db.session() as conn:
        cfg = repository.get_detection_config(conn)
    return {"rules": RULES, "config": cfg.to_dict()}


@app.get("/api/alerts")
def alerts(dataset_id: Optional[int] = None, severity: Optional[str] = None, status: Optional[str] = None,
           rule_id: Optional[str] = None, q: Optional[str] = Query(default=None, max_length=100),
           page: int = Query(default=1, ge=1), page_size: int = Query(default=50, ge=1, le=200)) -> dict:
    with db.session() as conn:
        ds = repository.resolve_dataset_id(conn, dataset_id)
        if ds is None:
            return {"items": [], "total": 0, "page": 1, "page_size": page_size, "pages": 1}
        return alert_store.list_alerts(conn, ds, severity=severity, status=status, rule_id=rule_id, q=q,
                                       page=page, page_size=page_size)


@app.get("/api/alerts/{alert_id}")
def alert_detail(alert_id: int) -> dict:
    with db.session() as conn:
        detail = alert_store.get_alert_detail(conn, alert_id)
        if detail is None:
            raise HTTPException(404, "Alert not found.")
        detail["dataset"] = repository.get_dataset(conn, detail["alert"]["dataset_id"])
    return detail


@app.patch("/api/alerts/{alert_id}")
def patch_alert(alert_id: int, body: AlertPatch) -> dict:
    try:
        with db.session() as conn:
            updated = alert_store.update_alert(conn, alert_id, body.status, body.notes)
    except alert_store.AlertError as exc:
        raise HTTPException(400, str(exc)) from exc
    if updated is None:
        raise HTTPException(404, "Alert not found.")
    return updated


# ---------------------------------------------------------------- analytics --
@app.get("/api/analytics/overview")
def analytics_overview(dataset_id: Optional[int] = None) -> dict:
    with db.session() as conn:
        ds = repository.resolve_dataset_id(conn, dataset_id)
        return {"empty": True} if ds is None else analytics.overview(conn, ds)


@app.get("/api/analytics/patterns")
def analytics_patterns(dataset_id: Optional[int] = None) -> dict:
    with db.session() as conn:
        ds = repository.resolve_dataset_id(conn, dataset_id)
        return {"empty": True} if ds is None else analytics.patterns(conn, ds)


# ----------------------------------------------------------------- settings --
@app.get("/api/settings")
def get_settings() -> dict:
    with db.session() as conn:
        cfg = repository.get_detection_config(conn)
    return {"detection": cfg.to_dict(), "max_upload_mb": config.max_upload_bytes() // 1_048_576,
            "max_events": config.max_events(), "allowed_extensions": list(config.ALLOWED_EXTENSIONS),
            "database_path": str(config.db_path()), "local_only": True}


@app.put("/api/settings/detection")
def put_detection_settings(body: dict[str, Any]) -> dict:
    try:
        cfg = config_from_dict(body)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    with db.session() as conn:
        repository.save_detection_config(conn, cfg)
    return cfg.to_dict()


@app.post("/api/settings/detection/reset")
def reset_detection_settings() -> dict:
    with db.session() as conn:
        repository.reset_detection_config(conn)
        return repository.get_detection_config(conn).to_dict()


# ------------------------------------------------------------------ reports --
@app.get("/api/reports/alert/{alert_id}")
def report_alert(alert_id: int) -> Response:
    with db.session() as conn:
        detail = alert_store.get_alert_detail(conn, alert_id)
        if detail is None:
            raise HTTPException(404, "Alert not found.")
        dataset = repository.get_dataset(conn, detail["alert"]["dataset_id"])
    return _pdf(reporting.build_alert_report(detail, dataset), f"sentinellogs-alert-{alert_id}.pdf")


@app.get("/api/reports/summary")
def report_summary(dataset_id: Optional[int] = None) -> Response:
    with db.session() as conn:
        ds = _require_dataset(conn, dataset_id)
        dataset = repository.get_dataset(conn, ds)
        overview = analytics.overview(conn, ds)
        patterns = analytics.patterns(conn, ds)
        alerts_all = alert_store.list_alerts(conn, ds, page_size=200)["items"]
    return _pdf(reporting.build_summary_report(dataset, overview, alerts_all, patterns), f"sentinellogs-summary-{ds}.pdf")


# Serve the built frontend (npm run build) when present, so one process is enough.
if config.FRONTEND_DIST.is_dir():
    app.mount("/", StaticFiles(directory=str(config.FRONTEND_DIST), html=True), name="frontend")
