"""Signature, timestamp and replay protection for vendor callbacks."""
from __future__ import annotations

import hashlib
import hmac
import time
from collections.abc import Mapping

from esign_adapter.contracts import EsignErrorCode, EsignProviderError

SIGNATURE_HEADER = "x-esign-signature"
TIMESTAMP_HEADER = "x-esign-timestamp"
EVENT_ID_HEADER = "x-esign-event-id"
DEFAULT_TOLERANCE_SECONDS = 300


def _header(headers: Mapping[str, str], name: str) -> str:
    for key, value in headers.items():
        if key.lower() == name:
            return value.strip()
    return ""


def compute_signature(secret: str, timestamp: str, raw_body: bytes) -> str:
    """HMAC-SHA256 over "<timestamp>.<raw body>", hex encoded."""
    mac = hmac.new(secret.encode("utf-8"),
                   timestamp.encode("utf-8") + b"." + raw_body,
                   hashlib.sha256)
    return mac.hexdigest()


def sign_headers(secret: str, raw_body: bytes, *, timestamp: int | None = None,
                 event_id: str | None = None) -> dict[str, str]:
    """Produce the three headers a vendor callback must carry."""
    ts = str(int(time.time()) if timestamp is None else timestamp)
    headers = {TIMESTAMP_HEADER: ts, SIGNATURE_HEADER: compute_signature(secret, ts, raw_body)}
    if event_id:
        headers[EVENT_ID_HEADER] = event_id
    return headers


def check_signature(secret: str, headers: Mapping[str, str], raw_body: bytes, *,
                    now: float | None = None,
                    tolerance_seconds: int = DEFAULT_TOLERANCE_SECONDS) -> None:
    """Raise ESIGN_AUTH_FAILED unless the callback is fresh and authentic."""
    if not secret:
        raise EsignProviderError(EsignErrorCode.ESIGN_AUTH_FAILED,
                                 "callback secret is not configured", http_status=500)
    signature = _header(headers, SIGNATURE_HEADER)
    timestamp = _header(headers, TIMESTAMP_HEADER)
    if not signature or not timestamp:
        raise EsignProviderError(EsignErrorCode.ESIGN_AUTH_FAILED,
                                 "callback signature headers are missing", http_status=401)
    try:
        issued_at = int(timestamp)
    except ValueError as exc:
        raise EsignProviderError(EsignErrorCode.ESIGN_AUTH_FAILED,
                                 "callback timestamp is not an integer",
                                 http_status=401) from exc
    current = time.time() if now is None else now
    skew = abs(current - issued_at)
    if skew > tolerance_seconds:
        raise EsignProviderError(
            EsignErrorCode.ESIGN_AUTH_FAILED,
            "callback timestamp outside the tolerated window (replay rejected)",
            http_status=401,
            provider_message=f"skew_seconds={int(skew)} tolerance={tolerance_seconds}",
        )
    expected = compute_signature(secret, timestamp, raw_body)
    if not hmac.compare_digest(expected, signature.lower()):
        raise EsignProviderError(EsignErrorCode.ESIGN_AUTH_FAILED,
                                 "callback signature mismatch", http_status=401)


class ReplayGuard:
    """Event-id plus signature cache, bounded and time based."""

    def __init__(self, ttl_seconds: int = DEFAULT_TOLERANCE_SECONDS,
                 max_entries: int = 4096) -> None:
        self.ttl_seconds = ttl_seconds
        self.max_entries = max_entries
        self._seen: dict[str, float] = {}

    def _evict(self, now: float) -> None:
        expired = [k for k, exp in self._seen.items() if exp <= now]
        for key in expired:
            self._seen.pop(key, None)
        while len(self._seen) > self.max_entries:
            self._seen.pop(next(iter(self._seen)))

    def seen(self, event_id: str, signature: str, now: float | None = None) -> bool:
        current = time.time() if now is None else now
        self._evict(current)
        key = f"{event_id}:{signature}"
        deadline = self._seen.get(key)
        if deadline is not None and deadline > current:
            return True
        self._seen[key] = current + self.ttl_seconds
        return False
