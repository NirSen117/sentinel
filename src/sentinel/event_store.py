"""Small local SQLite event store."""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class EventStore:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(path, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._connection:
            self._connection.execute(
                """CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    module_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    source TEXT,
                    destination TEXT,
                    protocol TEXT,
                    label TEXT NOT NULL,
                    confidence REAL,
                    details_json TEXT NOT NULL
                )"""
            )

    def add_alert(self, module_id: str, severity: str, label: str, confidence: float,
                  source: str = "", destination: str = "", protocol: str = "",
                  details: dict[str, Any] | None = None) -> int:
        created_at = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connection:
            cursor = self._connection.execute(
                """INSERT INTO alerts(created_at,module_id,severity,source,destination,protocol,label,confidence,details_json)
                   VALUES(?,?,?,?,?,?,?,?,?)""",
                (created_at, module_id, severity, source, destination, protocol, label,
                 confidence, json.dumps(details or {}, default=str)),
            )
            return int(cursor.lastrowid)

    def recent_alerts(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (max(1, min(limit, 1000)),)
            ).fetchall()
        results = []
        for row in rows:
            item = dict(row)
            item["details"] = json.loads(item.pop("details_json"))
            results.append(item)
        return results

    def close(self) -> None:
        with self._lock:
            self._connection.close()
