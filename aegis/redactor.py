import re
from dataclasses import dataclass, field

import joblib

from aegis.fpe_engine import FPEEngine, summarize_entities


@dataclass
class RedactResult:
    text: str
    pii_found: bool
    encrypted_fields: dict[str, list[str]] = field(default_factory=dict)


class Redactor:
    PATTERNS = {
        "AADHAAR": re.compile(r"\b\d{4}[ -]?\d{4}[ -]?\d{4}\b"),
        "PAN": re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", re.IGNORECASE),
        "ACCOUNT_NO": re.compile(r"\b\d{9,18}\b"),
        "PHONE": re.compile(r"\b(?:\+91[- ]?)?[6-9]\d{9}\b"),
        "IFSC": re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b", re.IGNORECASE),
        "EMAIL": re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[A-Za-z]{2,}\b"),
        "DOB": re.compile(r"\b(?:\d{2}[/-]\d{2}[/-]\d{4})\b"),
        "PASSPORT": re.compile(r"\b[A-PR-WYa-pr-wy][1-9]\d\s?\d{4}[1-9]\b"),
        "UPI_ID": re.compile(r"\b[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}\b"),
    }

    def __init__(self) -> None:
        self._ner_model = None
        self.fpe = FPEEngine()

    @property
    def loaded(self) -> bool:
        return self._ner_model is not None

    def load(self, model_dir: str) -> bool:
        try:
            self._ner_model = joblib.load(f"{model_dir}/redactor_ner_model.joblib")
            return True
        except Exception:
            self._ner_model = None
            return False

    def redact(self, text: str) -> RedactResult:
        working = text
        found: list[tuple[str, str]] = []

        for entity_type, pattern in self.PATTERNS.items():
            matches = list(pattern.finditer(working))
            for match in matches:
                original = match.group(0)
                replacement = self.fpe.encrypt(original, entity_type)
                if replacement != original:
                    found.append((entity_type, original))
                working = working.replace(original, replacement)

        if self.loaded and self._ner_model is not None:
            try:
                entities = self._ner_model.predict([text])[0]
                for item in entities:
                    if not isinstance(item, dict):
                        continue
                    value = str(item.get("text", "")).strip()
                    label = str(item.get("label", "PERSON")).upper()
                    if value and value in working:
                        replacement = self.fpe.encrypt(value, label)
                        working = working.replace(value, replacement)
                        found.append((label, value))
            except Exception:
                pass

        return RedactResult(text=working, pii_found=bool(found), encrypted_fields=summarize_entities(found))
