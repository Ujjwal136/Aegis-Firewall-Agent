from dataclasses import asdict
import csv
import json

from auditchain.entry import AuditEntry


def export_entries_json(entries: list[AuditEntry], path: str, merkle_root: str, chain_intact: bool) -> None:
    payload = {
        "merkle_root": merkle_root,
        "chain_intact": chain_intact,
        "entries": [asdict(entry) for entry in entries],
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)


def export_entries_csv(entries: list[AuditEntry], path: str) -> None:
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
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for entry in entries:
            writer.writerow({field: getattr(entry, field) for field in fields})
