import hashlib
import os
import secrets


def _looks_like_hex(value: str, length: int) -> bool:
    if len(value) != length:
        return False
    try:
        int(value, 16)
        return True
    except ValueError:
        return False


def get_or_create_fpe_secrets() -> tuple[str, str]:
    key = os.getenv("FPE_KEY", "").strip().lower()
    tweak = os.getenv("FPE_TWEAK", "").strip().lower()

    if not _looks_like_hex(key, 64):
        key = secrets.token_hex(32)
        os.environ["FPE_KEY"] = key

    if not _looks_like_hex(tweak, 14):
        tweak = secrets.token_hex(7)
        os.environ["FPE_TWEAK"] = tweak

    return key, tweak


def stable_token(value: str, prefix: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12].upper()
    return f"[{prefix}_{digest}]"
