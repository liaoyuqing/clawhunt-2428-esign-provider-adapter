"""HTTP transport rules shared by every real-vendor provider.

* 10 second timeout on every request;
* automatic exponential-backoff retry (at most 3 attempts) for *query* calls only;
* write calls (create / cancel / urge) are executed exactly once;
* every log line goes through the redaction pass.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any, Callable

import httpx

from esign_adapter.config import DEFAULT_MAX_RETRIES, DEFAULT_TIMEOUT_SECONDS
from esign_adapter.contracts import EsignErrorCode, EsignProviderError
from esign_adapter.errors import error_for_status, unavailable
from esign_adapter.logging_setup import log_event
from esign_adapter.redaction import redact_kv_text, redact_payload

QUERY_OPERATIONS = frozenset({"get_flow", "download_signed"})
WRITE_OPERATIONS = frozenset({"create_flow", "cancel_flow", "urge"})


@dataclass(frozen=True, slots=True)
class TransportPolicy:
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    max_retries: int = DEFAULT_MAX_RETRIES
    backoff_base_seconds: float = 0.5
    backoff_factor: float = 2.0
    max_backoff_seconds: float = 8.0

    def delay_for(self, attempt: int) -> float:
        """Seconds to wait before retry number ``attempt`` (1-based)."""
        return min(self.max_backoff_seconds,
                   self.backoff_base_seconds * (self.backoff_factor ** (attempt - 1)))

    def should_retry(self, operation: str, error: EsignProviderError,
                     attempt: int) -> bool:
        if operation not in QUERY_OPERATIONS:
            return False
        if error.code is not EsignErrorCode.ESIGN_UNAVAILABLE:
            return False
        return attempt < self.max_retries


@dataclass(slots=True)
class Attempt:
    number: int
    status: int | None = None
    error: EsignProviderError | None = None
    body: Any = None


@dataclass(slots=True)
class Outcome:
    operation: str
    attempts: list[Attempt] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.attempts)


def _safe_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() in {"content-type", "accept"}}


class HttpTransport:
    """httpx wrapper that owns timeout, retry, logging and error mapping."""

    def __init__(self, policy: TransportPolicy | None = None,
                 client: httpx.Client | None = None,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self.policy = policy or TransportPolicy()
        self._client = client
        self._sleep = sleep
        self.outcomes: list[Outcome] = []

    def request(self, operation: str, method: str, url: str, *,
                json_body: Any = None, headers: dict[str, str] | None = None,
                expect_bytes: bool = False) -> Any:
        if operation not in QUERY_OPERATIONS and operation not in WRITE_OPERATIONS:
            raise ValueError(f"unknown transport operation: {operation}")
        headers = headers or {}
        outcome = Outcome(operation=operation)
        self.outcomes.append(outcome)
        attempt_no = 0
        while True:
            attempt_no += 1
            started = time.perf_counter()
            log_event("provider_request", "provider request",
                      operation=operation, attempt=attempt_no,
                      max_retries=self.policy.max_retries,
                      payload={
                          "method": method,
                          "url": redact_kv_text(url),
                          "headers": _safe_headers(headers),
                          "body": redact_payload(json_body),
                      })
            attempt = Attempt(number=attempt_no)
            try:
                response = self._send(method, url, json_body, headers)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                error = unavailable("provider request failed in transit",
                                    exception=type(exc).__name__, attempts=attempt_no)
                attempt.error = error
                self._log_failure(operation, attempt_no, error, started)
            else:
                attempt.status = response.status_code
                preview = "" if expect_bytes else response.text[:200]
                mapped = error_for_status(response.status_code, attempts=attempt_no,
                                          provider_message=preview)
                if mapped is not None:
                    attempt.error = mapped
                    self._log_failure(operation, attempt_no, mapped, started)
                else:
                    attempt.body = self._decode(response, expect_bytes)
                    log_event("provider_response", "provider response",
                              operation=operation, status=response.status_code,
                              attempt=attempt_no,
                              duration_ms=round((time.perf_counter() - started) * 1000, 2),
                              payload=redact_payload(self._preview(attempt.body)))
                    outcome.attempts.append(attempt)
                    return attempt.body
            outcome.attempts.append(attempt)
            error = attempt.error
            if error is None or not self.policy.should_retry(operation, error, attempt_no):
                log_event("provider_giveup", "provider call not retried", level=30,
                          operation=operation, attempt=attempt_no,
                          error_code=str(error.code) if error else None)
                raise EsignProviderError(
                    error.code if error else EsignErrorCode.ESIGN_UNAVAILABLE,
                    f"{operation} failed after {attempt_no} attempt(s)",
                    http_status=attempt.status if error else None,
                    provider_message=error.provider_message if error else None,
                    retriable=bool(error and error.code is EsignErrorCode.ESIGN_UNAVAILABLE),
                    attempts=attempt_no,
                )
            delay = self.policy.delay_for(attempt_no)
            log_event("provider_retry", "retrying provider call", level=30,
                      operation=operation, attempt=attempt_no,
                      duration_ms=round((time.perf_counter() - started) * 1000, 2),
                      payload={"delay_seconds": delay})
            self._sleep(delay)

    def _send(self, method: str, url: str, json_body: Any,
              headers: dict[str, str]) -> httpx.Response:
        if self._client is not None:
            return self._client.request(method, url, json=json_body, headers=headers)
        with httpx.Client(timeout=self.policy.timeout_seconds) as client:
            return client.request(method, url, json=json_body, headers=headers)

    @staticmethod
    def _decode(response: httpx.Response, expect_bytes: bool) -> Any:
        if expect_bytes:
            return response.content
        try:
            return response.json()
        except (json.JSONDecodeError, ValueError):
            return {"raw": response.text}

    @staticmethod
    def _preview(body: Any) -> Any:
        if isinstance(body, bytes):
            return {"bytes": len(body), "content_type": "binary"}
        if isinstance(body, str):
            return body[:400]
        text = json.dumps(body, ensure_ascii=False, default=str)
        return json.loads(text) if len(text) <= 800 else {"truncated": text[:800]}

    @staticmethod
    def _log_failure(operation: str, attempt_no: int, error: EsignProviderError,
                     started: float) -> None:
        log_event("provider_error", "provider call failed", level=30,
                  operation=operation, attempt=attempt_no, status=error.http_status,
                  error_code=str(error.code),
                  duration_ms=round((time.perf_counter() - started) * 1000, 2),
                  payload={"provider_message": redact_kv_text(error.provider_message or "")})
