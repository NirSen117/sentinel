"""On-demand, background watch-folder, quarantine vault, and endpoint telemetry scanner for Sentinel."""
from __future__ import annotations
from datetime import datetime, timezone
import hashlib
import json
import logging
import shutil
import threading
import time
from pathlib import Path
from typing import Any
import pandas as pd

from src.app_paths import ensure_runtime_dirs, get_state_dir
from src.event_store import audit, save_events
from src.host_guard import inspect_generic_file, scan_host_telemetry
from src.malware_pipeline import malmem_features, predict_malware
from src.platform_inference import nids_features, predict_nids
from src.policy_config import load_config, save_config
from src.reporting import write_investigation_report

logger = logging.getLogger("SentinelScanner")


def _history_path() -> Path:
    dirs = ensure_runtime_dirs()
    return dirs["logs"] / "scan_history.jsonl"


def _append_history(entry: dict) -> None:
    hp = _history_path()
    with hp.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, default=str) + "\n")


def read_scan_history(limit: int = 100) -> list[dict]:
    hp = get_state_dir() / "logs" / "scan_history.jsonl"
    if not hp.exists():
        return []
    lines = hp.read_text(encoding="utf-8").splitlines()
    records = []
    for raw in reversed(lines[-limit:]):
        if raw.strip():
            try:
                records.append(json.loads(raw))
            except json.JSONDecodeError:
                continue
    return records


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def detect_csv_detector(frame: pd.DataFrame) -> str | None:
    cols = {str(c).strip() for c in frame.columns}
    if all(c in cols for c in nids_features()):
        return "nids"
    try:
        if all(c in cols for c in malmem_features()):
            return "malware"
    except FileNotFoundError:
        pass
    return None


def quarantine_file(
    src_path: str | Path,
    reason: str,
    module: str = "FILE_GUARD",
    metadata: dict[str, Any] | None = None,
    keep_original_ext: bool = False,
) -> Path:
    """Move a flagged file into the Sentinel Quarantine Vault with an immutable JSON manifest."""
    src = Path(src_path)
    if not src.exists():
        raise FileNotFoundError(f"Cannot quarantine missing file: {src}")
    dirs = ensure_runtime_dirs()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    sha256 = _sha256_file(src)
    suffix = "" if keep_original_ext else ".quar"
    dest_name = f"{stamp}_{src.name}{suffix}"
    dest = dirs["quarantine"] / dest_name
    shutil.move(str(src), str(dest))
    manifest = {
        "quarantine_id": dest.name,
        "original_file": src.name,
        "original_path": str(src.resolve()),
        "sha256": sha256,
        "size_bytes": dest.stat().st_size,
        "quarantined_utc": datetime.now(timezone.utc).isoformat(),
        "module": module,
        "reason": reason,
        **(metadata or {}),
    }
    dest.with_suffix(dest.suffix + ".manifest.json").write_text(
        json.dumps(manifest, indent=2, default=str), encoding="utf-8"
    )
    audit("system", "file_quarantined", {"quarantine_id": dest.name, "module": module, "reason": reason})
    return dest


def list_quarantine() -> list[dict[str, Any]]:
    dirs = ensure_runtime_dirs()
    qdir = dirs["quarantine"]
    items: list[dict[str, Any]] = []
    seen_files: set[str] = set()
    for manifest_file in sorted(qdir.glob("*.manifest.json"), reverse=True):
        try:
            data = json.loads(manifest_file.read_text(encoding="utf-8"))
        except Exception:
            data = {}
        payload_name = manifest_file.name[: -len(".manifest.json")]
        payload_path = qdir / payload_name
        if not payload_path.exists():
            continue
        seen_files.add(payload_name)
        items.append(
            {
                "quarantine_id": payload_name,
                "original_file": data.get("original_file", payload_name),
                "original_path": data.get("original_path", ""),
                "module": data.get("module", "UNKNOWN"),
                "reason": data.get("reason", f"{data.get('flagged_records', '?')} flagged record(s)"),
                "quarantined_utc": data.get("quarantined_utc", ""),
                "sha256": data.get("sha256", ""),
                "size_bytes": data.get("size_bytes", payload_path.stat().st_size),
                "flagged_records": data.get("flagged_records"),
                "records": data.get("records"),
                "report": data.get("report"),
            }
        )
    for orphan in sorted(qdir.iterdir(), reverse=True):
        if orphan.name.endswith(".manifest.json") or orphan.name in seen_files or not orphan.is_file():
            continue
        items.append(
            {
                "quarantine_id": orphan.name,
                "original_file": orphan.name,
                "original_path": "",
                "module": "UNKNOWN",
                "reason": "Quarantined artifact",
                "quarantined_utc": "",
                "sha256": _sha256_file(orphan),
                "size_bytes": orphan.stat().st_size,
            }
        )
    return items


def restore_quarantined_file(quarantine_id: str, restore_dir: str | Path | None = None) -> Path:
    dirs = ensure_runtime_dirs()
    safe_name = Path(quarantine_id).name
    qpath = dirs["quarantine"] / safe_name
    if not qpath.is_file():
        raise FileNotFoundError(f"Quarantined item not found: {safe_name}")
    manifest_path = qpath.with_suffix(qpath.suffix + ".manifest.json")
    manifest: dict[str, Any] = {}
    if manifest_path.exists():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception:
            manifest = {}

    orig_name = manifest.get("original_file") or (safe_name[:-5] if safe_name.endswith(".quar") else safe_name)
    if restore_dir:
        target_dir = Path(restore_dir)
    elif manifest.get("original_path"):
        target_dir = Path(manifest["original_path"]).parent
    else:
        target_dir = dirs["archive"]
    target_dir.mkdir(parents=True, exist_ok=True)
    dest = target_dir / orig_name
    if dest.exists():
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest = target_dir / f"restored_{stamp}_{orig_name}"
    shutil.move(str(qpath), str(dest))
    if manifest_path.exists():
        manifest_path.unlink(missing_ok=True)
    audit("operator", "quarantine_restored", {"quarantine_id": safe_name, "restored_to": str(dest)})
    return dest


def delete_quarantined_file(quarantine_id: str) -> bool:
    dirs = ensure_runtime_dirs()
    safe_name = Path(quarantine_id).name
    qpath = dirs["quarantine"] / safe_name
    if not qpath.is_file():
        raise FileNotFoundError(f"Quarantined item not found: {safe_name}")
    manifest_path = qpath.with_suffix(qpath.suffix + ".manifest.json")
    qpath.unlink()
    if manifest_path.exists():
        manifest_path.unlink(missing_ok=True)
    audit("operator", "quarantine_deleted", {"quarantine_id": safe_name})
    return True


def scan_csv_file(
    csv_path: str | Path,
    detector: str = "auto",
    task: str = "binary",
    model_name: str | None = None,
    move_processed: bool = False,
) -> dict:
    src_path = Path(csv_path)
    if not src_path.exists():
        raise FileNotFoundError(f"CSV file not found: {src_path}")
    dirs = ensure_runtime_dirs()
    df = pd.read_csv(src_path, low_memory=False)
    resolved = detect_csv_detector(df) if detector == "auto" else detector
    if resolved not in ("nids", "malware"):
        raise ValueError(
            f"Unable to match '{src_path.name}' to either the 70-feature NIDS schema or 52-feature CIC-MalMem-2022 schema."
        )

    if resolved == "nids":
        chosen_model = model_name or "LGBMClassifier"
        result = predict_nids(df, task=task, model_name=chosen_model)
        module_name = "NIDS"
    else:
        chosen_model = model_name or "LightGBM"
        result = predict_malware(df, task=task, model_name=chosen_model, source="auto")
        module_name = "MALWARE"

    save_events(module_name, result, src_path.name, df)
    flagged_mask = result["prediction_label"].astype(str).str.upper() != "BENIGN"
    flagged_count = int(flagged_mask.sum())
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_csv = dirs["scans"] / f"{src_path.stem}_{resolved}_{stamp}_scored.csv"
    pd.concat([df.reset_index(drop=True), result], axis=1).to_csv(out_csv, index=False)
    report_path = dirs["reports"] / f"scan_{src_path.stem}_{stamp}.html"
    write_investigation_report(result, module_name, report_path, src_path.name)

    disposition = "retained"
    dest_path = None
    if move_processed:
        if flagged_count > 0:
            dest_path = quarantine_file(
                src_path,
                reason=f"{flagged_count} flagged {module_name} record(s)",
                module=module_name,
                metadata={
                    "task": task,
                    "model": chosen_model,
                    "records": int(len(result)),
                    "flagged_records": flagged_count,
                    "scored_csv": str(out_csv),
                    "report": str(report_path),
                },
                keep_original_ext=True,
            )
            disposition = "quarantined"
        else:
            dest_path = dirs["archive"] / f"{stamp}_{src_path.name}"
            shutil.move(str(src_path), str(dest_path))
            disposition = "archived"

    summary = {
        "scanned_utc": datetime.now(timezone.utc).isoformat(),
        "file": src_path.name,
        "sha256": _sha256_file(dest_path if dest_path else src_path),
        "module": module_name,
        "task": task,
        "model": chosen_model,
        "records": int(len(result)),
        "flagged_records": flagged_count,
        "mean_confidence": float(result["confidence"].mean()) if "confidence" in result else None,
        "disposition": disposition,
        "scored_csv": str(out_csv),
        "report_html": str(report_path),
    }
    _append_history(summary)
    return summary


def scan_any_file(
    file_path: str | Path,
    detector: str = "auto",
    task: str = "binary",
    quarantine_flagged: bool = False,
) -> dict[str, Any]:
    """Scan either an ML-schema CSV or any generic host file (EICAR, IOC SHA-256, packed heuristic)."""
    p = Path(file_path)
    if not p.is_file():
        raise FileNotFoundError(f"File not found: {p}")
    if p.suffix.lower() == ".csv":
        try:
            return scan_csv_file(p, detector=detector, task=task, move_processed=quarantine_flagged)
        except ValueError:
            if detector != "auto":
                raise
    res = inspect_generic_file(p)
    flagged = bool(res["flagged"])
    if flagged:
        save_events(
            "FILE_GUARD",
            pd.DataFrame([{"prediction": 1, "prediction_label": res["verdict"], "confidence": res["confidence"]}]),
            p.name,
            pd.DataFrame([res]),
        )
        if quarantine_flagged:
            qdest = quarantine_file(
                p,
                reason="; ".join(res["reasons"]) or res["verdict"],
                module="FILE_GUARD",
                metadata={"verdict": res["verdict"], "entropy": res["entropy"]},
            )
            res["disposition"] = "quarantined"
            res["quarantine_path"] = str(qdest)
        else:
            res["disposition"] = "flagged_retained"
    else:
        res["disposition"] = "clean"
    history_entry = {
        "scanned_utc": res["scanned_utc"],
        "file": res["file"],
        "sha256": res["sha256"],
        "module": "FILE_GUARD",
        "task": "static",
        "model": "Hash/Heuristic",
        "records": 1,
        "flagged_records": 1 if flagged else 0,
        "mean_confidence": res["confidence"],
        "disposition": res["disposition"],
    }
    _append_history(history_entry)
    return res


def scan_directory(
    directory: str | Path,
    detector: str = "auto",
    task: str = "binary",
    move_processed: bool = False,
    include_all_files: bool = False,
) -> list[dict]:
    root = Path(directory)
    if not root.exists():
        raise FileNotFoundError(f"Directory not found: {root}")
    results = []
    targets = sorted(p for p in root.iterdir() if p.is_file()) if include_all_files else sorted(root.glob("*.csv"))
    for item in targets:
        try:
            if include_all_files:
                results.append(scan_any_file(item, detector=detector, task=task, quarantine_flagged=move_processed))
            else:
                results.append(scan_csv_file(item, detector=detector, task=task, move_processed=move_processed))
        except Exception as exc:
            entry = {
                "scanned_utc": datetime.now(timezone.utc).isoformat(),
                "file": item.name,
                "module": detector.upper(),
                "disposition": "error",
                "error": str(exc),
            }
            _append_history(entry)
            results.append(entry)
    return results


def scan_inbox_once(task: str = "binary") -> list[dict]:
    dirs = ensure_runtime_dirs()
    cfg = load_config()
    move_inbox = bool(cfg.get("auto_quarantine_inbox", True))
    results = []
    results.extend(scan_directory(dirs["inbox_auto"], detector="auto", task=task, move_processed=move_inbox))
    results.extend(scan_directory(dirs["inbox_nids"], detector="nids", task=task, move_processed=move_inbox))
    results.extend(scan_directory(dirs["inbox_malware"], detector="malware", task=task, move_processed=move_inbox))

    # Also scan custom watched folders configured by the operator (non-inbox paths)
    inbox_resolved = {
        dirs["inbox_auto"].resolve(),
        dirs["inbox_nids"].resolve(),
        dirs["inbox_malware"].resolve(),
    }
    quarantine_custom = bool(cfg.get("auto_quarantine_files", False))
    for folder_str in cfg.get("watched_folders", []):
        folder = Path(folder_str).expanduser()
        try:
            if folder.is_dir() and folder.resolve() not in inbox_resolved:
                results.extend(
                    scan_directory(
                        folder,
                        detector="auto",
                        task=task,
                        move_processed=quarantine_custom,
                        include_all_files=True,
                    )
                )
        except Exception as exc:
            logger.warning("Watched folder scan skipped (%s): %s", folder, exc)

    save_config({"last_inbox_scan_utc": datetime.now(timezone.utc).isoformat()})
    return results


def get_agent_status() -> dict:
    dirs = ensure_runtime_dirs()
    cfg = load_config()
    history = read_scan_history(limit=25)
    q_items = list_quarantine()
    return {
        "state_dir": str(dirs["state"]),
        "profile": cfg.get("profile", "desktop"),
        "realtime_protection": bool(cfg.get("realtime_protection", True)),
        "last_inbox_scan_utc": cfg.get("last_inbox_scan_utc"),
        "last_host_scan_utc": cfg.get("last_host_scan_utc"),
        "watch_folders": {
            "auto": str(dirs["inbox_auto"]),
            "nids": str(dirs["inbox_nids"]),
            "malware": str(dirs["inbox_malware"]),
        },
        "custom_watched_folders": cfg.get("watched_folders", []),
        "quarantine_dir": str(dirs["quarantine"]),
        "scans_dir": str(dirs["scans"]),
        "pending_inbox_files": {
            "auto": len(list(dirs["inbox_auto"].glob("*.csv"))),
            "nids": len(list(dirs["inbox_nids"].glob("*.csv"))),
            "malware": len(list(dirs["inbox_malware"].glob("*.csv"))),
        },
        "quarantined_files": len(q_items),
        "recent_scans": history,
    }


def run_agent_loop(interval_seconds: float | None = None, stop_event: threading.Event | None = None) -> None:
    dirs = ensure_runtime_dirs()
    logger.info("Sentinel Protection Agent started. Watching: %s", dirs["state"] / "inbox")
    last_host_sweep = 0.0
    while not (stop_event and stop_event.is_set()):
        cfg = load_config()
        sleep_s = float(interval_seconds if interval_seconds is not None else cfg.get("scan_interval_seconds", 5.0))
        if cfg.get("realtime_protection", True):
            try:
                scanned = scan_inbox_once()
                if scanned:
                    logger.info("Processed %d watched file(s).", len(scanned))
            except Exception as exc:
                logger.exception("Scanner agent inbox cycle error: %s", exc)

            host_interval = float(cfg.get("host_telemetry_interval_seconds", 60.0))
            now = time.monotonic()
            if host_interval > 0 and (now - last_host_sweep) >= host_interval:
                try:
                    host_res = scan_host_telemetry(persist_alerts=True)
                    last_host_sweep = now
                    if host_res["total_findings"] > 0:
                        logger.warning(
                            "Host Guard detected %d suspicious process/network finding(s).",
                            host_res["total_findings"],
                        )
                except Exception as exc:
                    logger.exception("Host telemetry sweep error: %s", exc)
        if stop_event:
            stop_event.wait(sleep_s)
        else:
            time.sleep(sleep_s)
