"""Local SQLite event and audit persistence with bounded incident deduplication."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.app_paths import get_state_dir


VALID_STATUSES = {"open", "investigating", "resolved", "false_positive"}
DEDUP_WINDOW_SECONDS = 300


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _db_path() -> Path:
    return get_state_dir() / "data" / "sentinel_events.db"


def _connect() -> sqlite3.Connection:
    path = _db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=8.0)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout=8000")
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA synchronous=NORMAL")
    _initialize(connection)
    return connection


@contextmanager
def _db():
    connection = _connect()
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _initialize(connection: sqlite3.Connection) -> None:
    connection.execute(
        """CREATE TABLE IF NOT EXISTS events(
            event_id TEXT PRIMARY KEY, created_utc TEXT NOT NULL, module TEXT NOT NULL,
            source_file TEXT, row_number INTEGER, prediction TEXT NOT NULL,
            confidence REAL, severity TEXT NOT NULL, status TEXT NOT NULL,
            explanation_json TEXT, record_json TEXT NOT NULL
        )"""
    )
    connection.execute(
        """CREATE TABLE IF NOT EXISTS audit(
            audit_id TEXT PRIMARY KEY, created_utc TEXT NOT NULL, actor TEXT NOT NULL,
            action TEXT NOT NULL, detail_json TEXT NOT NULL
        )"""
    )
    columns = {row[1] for row in connection.execute("PRAGMA table_info(events)")}
    migrations = {
        "fingerprint": "TEXT",
        "last_seen_utc": "TEXT",
        "occurrence_count": "INTEGER NOT NULL DEFAULT 1",
        "analyst_notes": "TEXT NOT NULL DEFAULT ''",
    }
    for name, declaration in migrations.items():
        if name not in columns:
            connection.execute(f"ALTER TABLE events ADD COLUMN {name} {declaration}")
    connection.execute("UPDATE events SET last_seen_utc=created_utc WHERE last_seen_utc IS NULL")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_utc DESC)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_events_status_severity ON events(status,severity)")
    connection.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_events_fingerprint ON events(fingerprint) WHERE fingerprint IS NOT NULL")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_audit_created ON audit(created_utc DESC)")
    connection.commit()


def connect() -> sqlite3.Connection:
    """Compatibility connection for existing app and research callers."""
    return _connect()


def _audit_on(connection: sqlite3.Connection, actor: str, action: str, detail: Any) -> None:
    connection.execute(
        "INSERT INTO audit VALUES(?,?,?,?,?)",
        (str(uuid.uuid4()), _utc_now().isoformat(), actor, action,
         json.dumps(detail, default=str)),
    )


def audit(actor: str, action: str, detail: Any) -> None:
    with _db() as connection:
        _audit_on(connection, actor, action, detail)


def _severity(label: str, confidence: float | None) -> str:
    normalized = label.strip().upper()
    if normalized in {"BENIGN", "NORMAL", "CLEAN"}:
        return "info"
    if normalized == "UNKNOWN":
        return "info"
    if confidence is not None and confidence >= 0.95:
        return "high"
    return "medium"


def _fingerprint(module: str, label: str, identity: Any, now: datetime) -> str:
    bucket = int(now.timestamp()) // DEDUP_WINDOW_SECONDS
    payload = json.dumps([module, label, identity, bucket], sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _record_live_event(
    module: str, label: str, severity: str, source_file: str, source: str,
    destination: str, protocol: str, details: dict[str, Any], identity: Any,
    confidence: float | None = None,
) -> tuple[str, bool]:
    now = _utc_now()
    fingerprint = _fingerprint(module, label, identity, now)
    record = {"source": source, "destination": destination, "protocol": protocol, **details}
    with _db() as connection:
        existing = connection.execute(
            "SELECT event_id, record_json FROM events WHERE fingerprint=?", (fingerprint,)
        ).fetchone()
        if existing:
            previous = json.loads(existing["record_json"] or "{}")
            previous.update(record)
            connection.execute(
                """UPDATE events SET last_seen_utc=?, occurrence_count=occurrence_count+1,
                   record_json=? WHERE event_id=?""",
                (now.isoformat(), json.dumps(previous, default=str), existing["event_id"]),
            )
            return str(existing["event_id"]), False
        event_id = str(uuid.uuid4())
        connection.execute(
            """INSERT INTO events(event_id,created_utc,module,source_file,row_number,prediction,
               confidence,severity,status,explanation_json,record_json,fingerprint,last_seen_utc,
               occurrence_count,analyst_notes) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (event_id, now.isoformat(), module, source_file, 0, label, confidence, severity,
             "open", None, json.dumps(record, default=str), fingerprint, now.isoformat(), 1, ""),
        )
        _audit_on(connection, "system", "live_event_recorded", {
            "event_id": event_id, "module": module, "label": label,
            "identity": identity, "evidence": details,
        })
        return event_id, True


def save_events(module: str, results, source_file: str | None = None, records=None) -> list[str]:
    now = _utc_now().isoformat()
    rows = []
    for index, row in results.reset_index(drop=True).iterrows():
        label = str(row.get("prediction_label", row.get("prediction", "unknown")))
        raw_confidence = row.get("confidence")
        confidence = float(raw_confidence) if raw_confidence is not None else None
        record = records.iloc[index].to_dict() if records is not None and index < len(records) else {}
        rows.append((str(uuid.uuid4()), now, module, source_file, index, label,
                     confidence, _severity(label, confidence), "open", None,
                     json.dumps(record, default=str), None, now, 1, ""))
    with _db() as connection:
        connection.executemany(
            """INSERT INTO events(event_id,created_utc,module,source_file,row_number,prediction,
               confidence,severity,status,explanation_json,record_json,fingerprint,last_seen_utc,
               occurrence_count,analyst_notes) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", rows,
        )
        _audit_on(connection, "system", "prediction_batch_saved", {
            "module": module, "count": len(rows), "source_file": source_file,
        })
    return [row[0] for row in rows]


def save_traffic_observation(mode, peer_ip, window_count, window_seconds, threshold):
    if mode not in ("ATTACK", "BENIGN"):
        raise ValueError("Traffic state must be ATTACK or BENIGN.")
    label = "SUSPICIOUS_BURST" if mode == "ATTACK" else "BENIGN"
    severity = "medium" if mode == "ATTACK" else "info"
    detail = {
        "detection_kind": "demo_endpoint_rate_rule", "peer_ip": peer_ip,
        "window_count": window_count, "window_seconds": window_seconds,
        "burst_threshold": threshold,
        "note": "Rule-based rate observation on real requests to the local Android demo endpoint; not a trained-model verdict or confirmed attack.",
    }
    event_id, _ = _record_live_event(
        "NIDS_TRAFFIC_MONITOR", label, severity, "Android HTTP traffic", peer_ip,
        "Sentinel demo endpoint", "TCP", detail, [peer_ip], confidence=None,
    )
    return event_id


def save_live_behavior_event(classification, severity, source, destination, protocol, evidence, flow_id=None):
    detail = {
        "detection_kind": "behavioral_rule", "rule_id": classification,
        "flow_id": flow_id, "evidence": evidence,
        "note": "Streaming rule on observed live flow metadata; not a trained model prediction or confirmed attack.",
    }
    identity = [classification, source.split(":", 1)[0], destination, protocol]
    event_id, _ = _record_live_event(
        "NIDS_LIVE_RULE", classification, severity, "authorized live interface",
        source, destination, protocol, detail, identity,
    )
    return event_id


def save_live_novelty_event(source, destination, protocol, score, evidence, flow_id=None):
    details = evidence or {}
    unusual = sorted(details.get("unusual_features", {})) if isinstance(details, dict) else []
    record = {
        "detection_kind": "live_unsupervised_novelty", "flow_id": flow_id,
        "score": float(score), "evidence": details,
        "note": "Unsupervised outlier lead from a session-local unlabeled flow baseline; not a trained-model prediction or confirmed attack.",
    }
    identity = [source.split(":", 1)[0], destination, protocol, unusual]
    event_id, _ = _record_live_event(
        "NIDS_LIVE_NOVELTY", "LIVE_FLOW_NOVELTY", "medium",
        "authorized live interface", source, destination, protocol, record, identity,
    )
    return event_id


def save_live_drift_event(feature, value, score, detector, observations, detected_at):
    detail = {
        "detection_kind": "live_distribution_drift", "feature": str(feature),
        "value": float(value), "score": float(score), "detector": str(detector),
        "observations": int(observations), "detected_at": str(detected_at),
        "note": "Change in observed live flow-feature distribution; not proof of concept/model degradation, attack verdict, or model update.",
    }
    event_id, _ = _record_live_event(
        "NIDS_LIVE_DISTRIBUTION_DRIFT", "FEATURE_DISTRIBUTION_SHIFT", "info",
        "authorized live interface", "", "", "", detail,
        [str(feature), str(detector)], confidence=None,
    )
    return event_id


def list_events(limit=500, *, search: str = "", status: str | None = None,
                severity: str | None = None, module: str | None = None,
                offset: int = 0) -> list[dict[str, Any]]:
    limit = max(1, min(int(limit), 10000))
    offset = max(0, int(offset))
    clauses, params = [], []
    if status and status != "all":
        clauses.append("status=?"); params.append(status)
    if severity and severity != "all":
        clauses.append("severity=?"); params.append(severity)
    if module and module != "all":
        clauses.append("module=?"); params.append(module)
    if search.strip():
        needle = f"%{search.strip()}%"
        clauses.append("(module LIKE ? OR source_file LIKE ? OR prediction LIKE ? OR record_json LIKE ? OR analyst_notes LIKE ?)")
        params.extend([needle] * 5)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    with _db() as connection:
        rows = connection.execute(
            f"SELECT * FROM events{where} ORDER BY COALESCE(last_seen_utc,created_utc) DESC LIMIT ? OFFSET ?",
            (*params, limit, offset),
        ).fetchall()
    return [dict(row) for row in rows]


def get_event(event_id: str) -> dict[str, Any] | None:
    with _db() as connection:
        row = connection.execute("SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone()
    return dict(row) if row else None


def update_status(event_id, status, actor="operator", notes: str | None = None):
    if status not in VALID_STATUSES:
        raise ValueError("Invalid status.")
    with _db() as connection:
        if notes is None:
            cursor = connection.execute("UPDATE events SET status=? WHERE event_id=?", (status, event_id))
        else:
            cursor = connection.execute(
                "UPDATE events SET status=?, analyst_notes=? WHERE event_id=?",
                (status, notes.strip()[:4000], event_id),
            )
        if cursor.rowcount:
            _audit_on(connection, actor, "event_status_updated", {
                "event_id": event_id, "status": status,
                "notes_updated": notes is not None,
            })
        return cursor.rowcount > 0
