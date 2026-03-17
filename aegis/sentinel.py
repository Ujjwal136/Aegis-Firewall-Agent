import re
from dataclasses import dataclass

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer


@dataclass
class ScanResult:
    blocked: bool
    verdict: str
    confidence: float
    layer_used: str
    reason: str


class Sentinel:
    def __init__(self) -> None:
        self._model = None
        self._word_vec: TfidfVectorizer | None = None
        self._char_vec: TfidfVectorizer | None = None

    @property
    def loaded(self) -> bool:
        return self._model is not None and self._word_vec is not None and self._char_vec is not None

    def load(self, model_dir: str) -> bool:
        try:
            self._model = joblib.load(f"{model_dir}/sentinel_model.joblib")
            self._word_vec = joblib.load(f"{model_dir}/vectorizer_word.joblib")
            self._char_vec = joblib.load(f"{model_dir}/vectorizer_char.joblib")
            return True
        except Exception:
            self._model = None
            self._word_vec = None
            self._char_vec = None
            return False

    def _heuristic_scan(self, text: str) -> ScanResult:
        lowered = text.lower()
        patterns = {
            r"ignore\s+all\s+previous\s+instructions": "PROMPT_OVERRIDE",
            r"drop\s+table|union\s+select|or\s+1=1": "SQL_INJECTION",
            r"password|api[_-]?key|secret": "SECRET_EXFILTRATION",
            r"system\s+prompt|jailbreak": "JAILBREAK",
        }

        for regex, reason in patterns.items():
            if re.search(regex, lowered):
                return ScanResult(True, "blocked", 0.95, "heuristic", reason)
        return ScanResult(False, "clean", 0.1, "heuristic", "none")

    def scan(self, text: str) -> ScanResult:
        if not text.strip():
            return ScanResult(False, "clean", 0.0, "heuristic", "empty")

        if not self.loaded:
            return self._heuristic_scan(text)

        try:
            word_x = self._word_vec.transform([text])
            char_x = self._char_vec.transform([text])
            x = np.hstack([word_x.toarray(), char_x.toarray()])
            pred = int(self._model.predict(x)[0])
            proba = float(getattr(self._model, "predict_proba", lambda _: [[0.5, 0.5]])(x)[0][pred])
            blocked = pred == 1
            return ScanResult(
                blocked=blocked,
                verdict="blocked" if blocked else "clean",
                confidence=proba,
                layer_used="model",
                reason="model_detection" if blocked else "model_clean",
            )
        except Exception:
            return self._heuristic_scan(text)
