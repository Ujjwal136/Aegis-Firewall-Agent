import json
import os
from contextlib import contextmanager
from threading import Lock

from auditchain.entry import AuditEntry
from auditchain.storage.base import BaseStorage


class FileStorage(BaseStorage):
    def __init__(self, file_path: str = "auditchain.json") -> None:
        self.file_path = file_path
        self._lock = Lock()
        if not os.path.exists(self.file_path):
            with open(self.file_path, "w", encoding="utf-8") as f:
                json.dump([], f)

    @contextmanager
    def _locked_file(self, mode: str):
        with self._lock:
            with open(self.file_path, mode, encoding="utf-8") as fh:
                try:
                    import msvcrt

                    lock_mode = msvcrt.LK_LOCK if "w" in mode or "+" in mode else msvcrt.LK_RLCK
                    msvcrt.locking(fh.fileno(), lock_mode, 1)
                except Exception:
                    pass
                try:
                    yield fh
                finally:
                    try:
                        import msvcrt

                        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                    except Exception:
                        pass

    @staticmethod
    def _from_dict(row: dict) -> AuditEntry:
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
            event_subtype=row.get("event_subtype", ""),
            confidence=float(row.get("confidence", 0.0)),
            layer_used=row.get("layer_used", ""),
            payload=row.get("payload", {}),
        )

    @staticmethod
    def _to_dict(entry: AuditEntry) -> dict:
        return {
            "entry_id": entry.entry_id,
            "event_type": entry.event_type,
            "source": entry.source,
            "payload_hash": entry.payload_hash,
            "entry_hash": entry.entry_hash,
            "merkle_root": entry.merkle_root,
            "timestamp_utc": entry.timestamp_utc,
            "session_id": entry.session_id,
            "sequence": entry.sequence,
            "prev_hash": entry.prev_hash,
            "event_subtype": entry.event_subtype,
            "confidence": entry.confidence,
            "layer_used": entry.layer_used,
            "payload": entry.payload,
        }

    def _read_all_dicts(self) -> list[dict]:
        with self._locked_file("r") as f:
            raw = f.read().strip()
            if not raw:
                return []
            return json.loads(raw)

    def _write_all_dicts(self, rows: list[dict]) -> None:
        with self._locked_file("w") as f:
            json.dump(rows, f, indent=2)

    def save(self, entry: AuditEntry) -> None:
        rows = self._read_all_dicts()
        rows = [r for r in rows if r.get("entry_id") != entry.entry_id]
        rows.append(self._to_dict(entry))
        rows.sort(key=lambda x: int(x.get("sequence", 0)))
        self._write_all_dicts(rows)

    def get_all(self) -> list[AuditEntry]:
        rows = self._read_all_dicts()
        rows.sort(key=lambda x: int(x.get("sequence", 0)))
        return [self._from_dict(r) for r in rows]

    def get_by_id(self, entry_id: str) -> AuditEntry | None:
        for row in self._read_all_dicts():
            if row.get("entry_id") == entry_id:
                return self._from_dict(row)
        return None

    def get_by_session(self, session_id: str) -> list[AuditEntry]:
        rows = [r for r in self._read_all_dicts() if r.get("session_id") == session_id]
        rows.sort(key=lambda x: int(x.get("sequence", 0)))
        return [self._from_dict(r) for r in rows]

    def get_by_event_type(self, event_type: str) -> list[AuditEntry]:
        rows = [r for r in self._read_all_dicts() if r.get("event_type") == event_type]
        rows.sort(key=lambda x: int(x.get("sequence", 0)))
        return [self._from_dict(r) for r in rows]

    def count(self) -> int:
        return len(self._read_all_dicts())

    def clear(self) -> None:
        self._write_all_dicts([])
