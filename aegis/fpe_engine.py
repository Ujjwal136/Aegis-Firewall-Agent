import re
from collections import defaultdict

from ff3 import FF3Cipher

from aegis.key_manager import get_or_create_fpe_secrets, stable_token


class FPEEngine:
    _FPE_TYPES = {
        "AADHAAR": "0123456789",
        "PAN": "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        "ACCOUNT_NO": "0123456789",
        "PHONE": "0123456789",
        "IFSC": "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
    }

    _TOKEN_TYPES = {"EMAIL", "DOB", "PASSPORT", "PERSON", "UPI_ID"}

    def __init__(self) -> None:
        self.key, self.tweak = get_or_create_fpe_secrets()

    def _cipher(self, alphabet: str) -> FF3Cipher:
        return FF3Cipher.withCustomAlphabet(self.key, self.tweak, alphabet)

    def _normalize(self, value: str, alphabet: str) -> tuple[str, list[int]]:
        allowed = set(alphabet)
        chars = []
        positions = []
        for i, ch in enumerate(value.upper()):
            if ch in allowed:
                chars.append(ch)
                positions.append(i)
        return "".join(chars), positions

    def _restore(self, original: str, transformed: str, positions: list[int]) -> str:
        arr = list(original.upper())
        for idx, pos in enumerate(positions):
            arr[pos] = transformed[idx]
        return "".join(arr)

    def encrypt(self, value: str, entity_type: str) -> str:
        entity_type = entity_type.upper()
        if entity_type in self._TOKEN_TYPES:
            return f"[{entity_type}_REDACTED]"
        if entity_type not in self._FPE_TYPES:
            return stable_token(value, entity_type)

        alphabet = self._FPE_TYPES[entity_type]
        cleaned, positions = self._normalize(value, alphabet)
        if len(cleaned) < 6:
            return stable_token(value, entity_type)

        try:
            encrypted = self._cipher(alphabet).encrypt(cleaned)
            return self._restore(value, encrypted, positions)
        except Exception:
            return stable_token(value, entity_type)

    def decrypt(self, value: str, entity_type: str) -> str:
        entity_type = entity_type.upper()
        if entity_type in self._TOKEN_TYPES:
            return value
        if entity_type not in self._FPE_TYPES:
            return value

        alphabet = self._FPE_TYPES[entity_type]
        cleaned, positions = self._normalize(value, alphabet)
        if len(cleaned) < 6:
            return value

        try:
            decrypted = self._cipher(alphabet).decrypt(cleaned)
            return self._restore(value, decrypted, positions)
        except Exception:
            return value


def summarize_entities(entities: list[tuple[str, str]]) -> dict[str, list[str]]:
    grouped: dict[str, list[str]] = defaultdict(list)
    for entity_type, value in entities:
        grouped[entity_type].append(value)
    return dict(grouped)
