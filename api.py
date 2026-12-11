"""Private inference & endpoint protection API. Configure TLS and SENTINEL_API_KEY in production."""
from __future__ import annotations
import hmac
import io
import json
from pathlib import Path
from typing import Any

import pandas as pd
from fastapi import Depends, FastAPI, File, Header, HTTPException, UploadFile
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from src.app_paths import get_bundle_dir, get_state_dir
from src.event_store import list_events, save_events
from src.host_guard import collect_system_summary, scan_host_telemetry
from src.malware_pipeline import list_pretrained_malware_models, predict_malware
from src.platform_inference import predict_nids
from src.policy_config import load_config, save_config
from src.scanner_agent import (
    delete_quarantined_file,
    get_agent_status,
    list_quarantine,
    restore_quarantined_file,
    scan_any_file,
    scan_directory,
    scan_inbox_once,
)

app = FastAPI(title="Sentinel Cyber Defence API", version="2.1.0")
MAX_UPLOAD_BYTES = 50 * 1024 * 1024


def require_api_key(
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
) -> None:
    expected = str(load_config().get("api_token") or "").strip()
    if not expected:
        return
    supplied = (x_api_key or "").strip()
    if not supplied and authorization and authorization.lower().startswith("bearer "):
        supplied = authorization[7:].strip()
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Valid X-API-Key or Bearer token required.")


class ScanPathRequest(BaseModel):
    path: str
    detector: str = "auto"
    task: str = "binary"
    quarantine_flagged: bool = False
    include_all_files: bool = True


class PolicyUpdateRequest(BaseModel):
    realtime_protection: bool | None = None
    scan_interval_seconds: float | None = None
    host_telemetry_interval_seconds: float | None = None
    auto_quarantine_inbox: bool | None = None
    auto_quarantine_files: bool | None = None
    watched_folders: list[str] | None = None


async def read_csv(file: UploadFile) -> pd.DataFrame:
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Upload a .csv file.")
    content = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="CSV exceeds 50 MB API limit.")
    try:
        return pd.read_csv(io.BytesIO(content), low_memory=False)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Unable to parse CSV: {exc}")


@app.get("/health")
def health() -> dict[str, Any]:
    cfg = load_config()
    return {
        "status": "ok",
        "service": "sentinel",
        "profile": cfg.get("profile", "desktop"),
        "realtime_protection": bool(cfg.get("realtime_protection", True)),
        "auth_enabled": bool(str(cfg.get("api_token") or "").strip()),
        "state_dir": str(get_state_dir()),
        "malware_models": list_pretrained_malware_models("binary"),
    }


@app.get("/modules", dependencies=[Depends(require_api_key)])
def modules() -> dict[str, Any]:
    return {
        "modules": ["nids", "malware", "host_guard", "file_guard"],
        "nids_models": [
            "LGBMClassifier",
            "XGBClassifier",
            "RandomForestClassifier",
            "ExtraTreesClassifier",
            "DecisionTreeClassifier",
            "LogisticRegression",
        ],
        "malware_models": list_pretrained_malware_models("binary"),
        "malware_tasks": ["binary", "multiclass"],
        "custom_malware_available": (get_state_dir() / "outputs/models/malware_pipeline.joblib").exists()
        or (get_bundle_dir() / "outputs/models/malware_pipeline.joblib").exists(),
    }


@app.get("/agent/status", dependencies=[Depends(require_api_key)])
def agent_status() -> dict[str, Any]:
    return get_agent_status()


@app.post("/agent/scan", dependencies=[Depends(require_api_key)])
def agent_scan(directory: str = "", detector: str = "auto", task: str = "binary") -> dict[str, Any]:
    try:
        if directory.strip():
            return {"results": scan_directory(directory.strip(), detector=detector, task=task, move_processed=False)}
        return {"results": scan_inbox_once(task=task)}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/scan/path", dependencies=[Depends(require_api_key)])
def scan_path(req: ScanPathRequest) -> dict[str, Any]:
    p = Path(req.path.strip()).expanduser()
    try:
        if p.is_dir():
            return {
                "results": scan_directory(
                    p,
                    detector=req.detector,
                    task=req.task,
                    move_processed=req.quarantine_flagged,
                    include_all_files=req.include_all_files,
                )
            }
        return {
            "result": scan_any_file(
                p,
                detector=req.detector,
                task=req.task,
                quarantine_flagged=req.quarantine_flagged,
            )
        }
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/host/summary", dependencies=[Depends(require_api_key)])
def host_summary() -> dict[str, Any]:
    return collect_system_summary()


@app.post("/host/scan", dependencies=[Depends(require_api_key)])
def host_scan(persist_alerts: bool = True) -> dict[str, Any]:
    res = scan_host_telemetry(persist_alerts=persist_alerts)
    return {k: v for k, v in res.items() if k not in ("processes", "connections")}


@app.get("/quarantine", dependencies=[Depends(require_api_key)])
def quarantine_list() -> dict[str, Any]:
    return {"items": list_quarantine()}


@app.post("/quarantine/{quarantine_id}/restore", dependencies=[Depends(require_api_key)])
def quarantine_restore(quarantine_id: str, restore_dir: str | None = None) -> dict[str, Any]:
    try:
        dest = restore_quarantined_file(quarantine_id, restore_dir=restore_dir)
        return {"restored_to": str(dest)}
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.delete("/quarantine/{quarantine_id}", dependencies=[Depends(require_api_key)])
def quarantine_delete(quarantine_id: str) -> dict[str, Any]:
    try:
        delete_quarantined_file(quarantine_id)
        return {"deleted": quarantine_id}
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/events", dependencies=[Depends(require_api_key)])
def events(limit: int = 200) -> dict[str, Any]:
    return {"events": list_events(limit=limit)}


@app.get("/config", dependencies=[Depends(require_api_key)])
def get_policy_config() -> dict[str, Any]:
    cfg = load_config()
    cfg["api_token"] = "***" if cfg.get("api_token") else ""
    return cfg


@app.post("/config", dependencies=[Depends(require_api_key)])
def update_policy_config(req: PolicyUpdateRequest) -> dict[str, Any]:
    updates = {k: v for k, v in req.model_dump().items() if v is not None}
    updated = save_config(updates)
    updated["api_token"] = "***" if updated.get("api_token") else ""
    return updated


@app.post("/predict/nids", dependencies=[Depends(require_api_key)])
async def nids(file: UploadFile = File(...), task: str = "binary", model: str = "LGBMClassifier") -> JSONResponse:
    try:
        df = await read_csv(file)
        result = predict_nids(df, task, model)
        save_events("NIDS", result, file.filename, df)
        return JSONResponse(json.loads(result.to_json(orient="records")))
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/predict/malware", dependencies=[Depends(require_api_key)])
async def malware(
    file: UploadFile = File(...), task: str = "binary", model: str = "LightGBM", source: str = "auto"
) -> JSONResponse:
    try:
        df = await read_csv(file)
        result = predict_malware(df, task=task, model_name=model, source=source)
        save_events("MALWARE", result, file.filename, df)
        return JSONResponse(json.loads(result.to_json(orient="records")))
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))
