import csv
import hashlib
import json
import uuid
from collections import Counter
from datetime import UTC, datetime

from auditchain.entry import AuditEntry
from auditchain.merkle import MerkleTree
from auditchain.storage.base import BaseStorage
from auditchain.storage.file_backend import FileStorage
from auditchain.storage.sqlite_backend import SQLiteStorage
from auditchain.verifier import ChainVerifier


class _MemoryStorage(BaseStorage):
    def __init__(self) -> None:
        self._entries: list[AuditEntry] = []

    def save(self, entry: AuditEntry) -> None:
        self._entries = [e for e in self._entries if e.entry_id != entry.entry_id]
        self._entries.append(entry)
        self._entries.sort(key=lambda x: x.sequence)

    def get_all(self) -> list[AuditEntry]:
        return list(self._entries)

    def get_by_id(self, entry_id: str) -> AuditEntry | None:
        return next((e for e in self._entries if e.entry_id == entry_id), None)

    def get_by_session(self, session_id: str) -> list[AuditEntry]:
        return [e for e in self._entries if e.session_id == session_id]

    def get_by_event_type(self, event_type: str) -> list[AuditEntry]:
        return [e for e in self._entries if e.event_type == event_type]

    def count(self) -> int:
        return len(self._entries)

    def clear(self) -> None:
        self._entries = []


class AuditChain:
    """
    AuditChain - Tamper-Evident Compliance Ledger.
    """

    def __init__(
        self,
        storage: str = "sqlite",
        db_path: str = "auditchain.db",
        file_path: str = "auditchain.json",
    ) -> None:
        if storage == "sqlite":
            self.storage: BaseStorage = SQLiteStorage(db_path=db_path)
        elif storage == "file":
            self.storage = FileStorage(file_path=file_path)
        elif storage == "memory":
            self.storage = _MemoryStorage()
        else:
            raise ValueError("storage must be one of: sqlite, file, memory")

        self.tree = MerkleTree()
        for entry in self.storage.get_all():
            self.tree.add_leaf(entry.entry_hash)

    @staticmethod
    def _hash_payload(payload: dict) -> str:
        material = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    @staticmethod
    def _derive_entry_hash(
        entry_id: str,
        event_type: str,
        source: str,
        payload_hash: str,
        timestamp_utc: str,
        session_id: str,
        sequence: int,
        prev_hash: str,
    ) -> str:
        raw = (
            f"{entry_id}|{event_type}|{source}|{payload_hash}|"
            f"{timestamp_utc}|{session_id}|{sequence}|{prev_hash}"
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def commit(
        self,
        event_type: str,
        source: str,
        payload: dict,
        session_id: str = "",
        event_subtype: str = "",
        confidence: float = 0.0,
        layer_used: str = "",
    ) -> AuditEntry:
        entry_id = str(uuid.uuid4())
        timestamp_utc = datetime.now(UTC).isoformat()
        payload_hash = self._hash_payload(payload)

        entries = self.storage.get_all()
        prev_hash = entries[-1].entry_hash if entries else "0" * 64
        sequence = self.storage.count() + 1

        entry_hash = self._derive_entry_hash(
            entry_id=entry_id,
            event_type=event_type,
            source=source,
            payload_hash=payload_hash,
            timestamp_utc=timestamp_utc,
            session_id=session_id,
            sequence=sequence,
            prev_hash=prev_hash,
        )

        self.tree.add_leaf(entry_hash)
        merkle_root = self.tree.get_root()

        entry = AuditEntry(
            entry_id=entry_id,
            event_type=event_type,
            source=source,
            payload_hash=payload_hash,
            entry_hash=entry_hash,
            merkle_root=merkle_root,
            timestamp_utc=timestamp_utc,
            session_id=session_id,
            sequence=sequence,
            prev_hash=prev_hash,
            event_subtype=event_subtype,
            confidence=confidence,
            layer_used=layer_used,
            payload=payload,
        )
        self.storage.save(entry)
        return entry

    def verify(self, entry_id: str) -> dict:
        entry = self.storage.get_by_id(entry_id)
        if entry is None:
            return {
                "entry_id": entry_id,
                "valid": False,
                "tampered": True,
                "stored_hash": "",
                "derived_hash": "",
                "merkle_proof_valid": False,
            }

        derived_hash = self._derive_entry_hash(
            entry_id=entry.entry_id,
            event_type=entry.event_type,
            source=entry.source,
            payload_hash=self._hash_payload(entry.payload),
            timestamp_utc=entry.timestamp_utc,
            session_id=entry.session_id,
            sequence=entry.sequence,
            prev_hash=entry.prev_hash,
        )
        valid = derived_hash == entry.entry_hash

        entries = self.storage.get_all()
        index = next((i for i, e in enumerate(entries) if e.entry_id == entry_id), -1)
        proof_valid = False
        if index >= 0:
            try:
                proof = self.tree.get_proof(index)
                leaf_hash = hashlib.sha256(entry.entry_hash.encode("utf-8")).hexdigest()
                proof_valid = self.tree.verify_proof(leaf_hash, proof, self.tree.get_root())
            except Exception:
                proof_valid = False

        return {
            "entry_id": entry.entry_id,
            "valid": valid,
            "tampered": not valid,
            "stored_hash": entry.entry_hash,
            "derived_hash": derived_hash,
            "merkle_proof_valid": proof_valid,
        }

    def verify_all(self) -> dict:
        entries = self.storage.get_all()
        chain_report = ChainVerifier.verify_chain(entries)
        tampered_ids = [item["entry_id"] for item in chain_report["entries"] if not item["valid"]]
        return {
            "total": len(entries),
            "valid": len(entries) - len(tampered_ids),
            "tampered": len(tampered_ids),
            "tampered_entry_ids": tampered_ids,
            "merkle_root": chain_report["merkle_root"],
            "chain_intact": chain_report["chain_intact"],
        }

    def get_all(self) -> list[AuditEntry]:
        return self.storage.get_all()

    def get_by_session(self, session_id: str) -> list[AuditEntry]:
        return self.storage.get_by_session(session_id)

    def get_by_event_type(self, event_type: str) -> list[AuditEntry]:
        return self.storage.get_by_event_type(event_type)

    def stats(self) -> dict:
        entries = self.storage.get_all()
        event_counts = Counter(e.event_type for e in entries)
        source_counts = Counter(e.source for e in entries)
        sessions = {e.session_id for e in entries if e.session_id}
        verify_report = self.verify_all()
        return {
            "total": len(entries),
            "by_event_type": dict(event_counts),
            "by_source": dict(source_counts),
            "unique_sessions": len(sessions),
            "merkle_root": self.tree.get_root(),
            "chain_intact": verify_report["chain_intact"],
            "first_entry": entries[0].timestamp_utc if entries else None,
            "last_entry": entries[-1].timestamp_utc if entries else None,
        }

    def export_json(self, path: str) -> None:
        entries = self.storage.get_all()
        payload = {
            "merkle_root": self.tree.get_root(),
            "chain_intact": self.verify_all()["chain_intact"],
            "entries": [e.__dict__ for e in entries],
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)

    def export_csv(self, path: str) -> None:
        entries = self.storage.get_all()
        fields = [
            "entry_id",
            "event_type",
            "source",
            "event_subtype",
            "confidence",
            "session_id",
            "timestamp_utc",
            "entry_hash",
            "merkle_root",
        ]
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            for e in entries:
                writer.writerow({k: getattr(e, k) for k in fields})
