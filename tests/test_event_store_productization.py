import json
import sqlite3

from src import event_store


def test_live_findings_deduplicate_and_increment_occurrences(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))
    first = event_store.save_live_behavior_event(
        "POSSIBLE_PORT_SCAN", "medium", "10.0.0.8:51000", "10.0.0.1:22", "TCP",
        {"distinct_ports": 12}, "flow-a",
    )
    second = event_store.save_live_behavior_event(
        "POSSIBLE_PORT_SCAN", "medium", "10.0.0.8:51001", "10.0.0.1:22", "TCP",
        {"distinct_ports": 14}, "flow-b",
    )
    assert second == first
    rows = event_store.list_events(limit=10)
    assert len(rows) == 1
    assert rows[0]["occurrence_count"] == 2
    assert json.loads(rows[0]["record_json"])["evidence"]["distinct_ports"] == 14


def test_event_filter_status_note_and_details(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))
    event_id = event_store.save_live_behavior_event(
        "POSSIBLE_PORT_SCAN", "high", "192.168.1.4:51000", "192.168.1.1:22", "TCP",
        {"ports": [22, 23, 80]}, "flow-c",
    )
    assert event_store.update_status(event_id, "investigating", notes="Reviewing related connections")
    filtered = event_store.list_events(search="related connections", status="investigating", severity="high")
    assert [row["event_id"] for row in filtered] == [event_id]
    detail = event_store.get_event(event_id)
    assert detail["analyst_notes"] == "Reviewing related connections"
    assert detail["status"] == "investigating"


def test_invalid_event_status_is_rejected():
    try:
        event_store.update_status("missing", "promoted")
    except ValueError as exc:
        assert "Invalid status" in str(exc)
    else:
        raise AssertionError("An unsupported event status was accepted")


def test_legacy_event_database_migrates_without_losing_rows(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))
    database = tmp_path / "data" / "sentinel_events.db"
    database.parent.mkdir(parents=True)
    with sqlite3.connect(database) as connection:
        connection.execute("""CREATE TABLE events(
            event_id TEXT PRIMARY KEY, created_utc TEXT NOT NULL, module TEXT NOT NULL,
            source_file TEXT, row_number INTEGER, prediction TEXT NOT NULL,
            confidence REAL, severity TEXT NOT NULL, status TEXT NOT NULL,
            explanation_json TEXT, record_json TEXT NOT NULL
        )""")
        connection.execute(
            "INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            ("legacy-1", "2026-01-01T00:00:00+00:00", "NIDS", "old.csv", 0,
             "BENIGN", None, "info", "open", None, "{}"),
        )

    row = event_store.get_event("legacy-1")
    assert row["prediction"] == "BENIGN"
    assert row["last_seen_utc"] == row["created_utc"]
    assert row["occurrence_count"] == 1
    assert row["analyst_notes"] == ""
