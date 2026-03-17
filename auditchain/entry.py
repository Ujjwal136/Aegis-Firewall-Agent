from dataclasses import dataclass, field
from typing import Any


@dataclass
class AuditEntry:
    entry_id: str
    event_type: str
    source: str
    payload_hash: str
    entry_hash: str
    merkle_root: str
    timestamp_utc: str
    session_id: str
    sequence: int
    prev_hash: str
    event_subtype: str = ""
    confidence: float = 0.0
    layer_used: str = ""
    payload: dict[str, Any] = field(default_factory=dict)
