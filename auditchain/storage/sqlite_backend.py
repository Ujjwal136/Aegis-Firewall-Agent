import json
import sqlite3
from threading import Lock

from auditchain.entry import AuditEntry
from auditchain.storage.base import BaseStorage


class SQLiteStorage(BaseStorage):
    def __init__(self, db_path: str = "auditchain.db") -> None:
        self.db_path = db_path
        self._lock = Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._create_table()

    def _create_table(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_entries (
                    entry_id      TEXT PRIMARY KEY,
                    event_type    TEXT NOT NULL,
                    source        TEXT NOT NULL,
                    payload_hash  TEXT NOT NULL,
                    entry_hash    TEXT NOT NULL,
                    merkle_root   TEXT NOT NULL,
                    timestamp_utc TEXT NOT NULL,
                    session_id    TEXT NOT NULL,
                    sequence      INTEGER NOT NULL,
                    prev_hash     TEXT NOT NULL,
                    event_subtype TEXT,
                    confidence    REAL,
                    layer_used    TEXT,
                    payload       TEXT
                )
                """
            )

    @staticmethod
    def _to_entry(row: sqlite3.Row) -> AuditEntry:
        payload = json.loads(row["payload"] or "{}")
        return AuditEntry(
            entry_id=row["entry_id"],
            event_type=row["event_type"],
            source=row["source"],
            payload_hash=row["payload_hash"],
            entry_hash=row["entry_hash"],
            merkle_root=row["merkle_root"],
            timestamp_utc=row["timestamp_utc"],
            session_id=row["session_id"],
            sequence=int(row["sequence"]),
            prev_hash=row["prev_hash"],
            event_subtype=row["event_subtype"] or "",
            confidence=float(row["confidence"] or 0.0),
            layer_used=row["layer_used"] or "",
            payload=payload,
        )

    def save(self, entry: AuditEntry) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO audit_entries (
                    entry_id, event_type, source, payload_hash, entry_hash,
                    merkle_root, timestamp_utc, session_id, sequence, prev_hash,
                    event_subtype, confidence, layer_used, payload
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.entry_id,
                    entry.event_type,
                    entry.source,
                    entry.payload_hash,
                    entry.entry_hash,
                    entry.merkle_root,
                    entry.timestamp_utc,
                    entry.session_id,
                    entry.sequence,
                    entry.prev_hash,
                    entry.event_subtype,
                    entry.confidence,
                    entry.layer_used,
                    json.dumps(entry.payload, sort_keys=True),
                ),
            )

    def get_all(self) -> list[AuditEntry]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM audit_entries ORDER BY sequence ASC").fetchall()
        return [self._to_entry(r) for r in rows]

    def get_by_id(self, entry_id: str) -> AuditEntry | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM audit_entries WHERE entry_id = ?", (entry_id,)).fetchone()
        return self._to_entry(row) if row else None

    def get_by_session(self, session_id: str) -> list[AuditEntry]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_entries WHERE session_id = ? ORDER BY sequence ASC", (session_id,)
            ).fetchall()
        return [self._to_entry(r) for r in rows]

    def get_by_event_type(self, event_type: str) -> list[AuditEntry]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_entries WHERE event_type = ? ORDER BY sequence ASC", (event_type,)
            ).fetchall()
        return [self._to_entry(r) for r in rows]

    def count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) as c FROM audit_entries").fetchone()
        return int(row["c"])

    def clear(self) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM audit_entries")
