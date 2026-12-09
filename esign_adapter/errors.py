"""Provider error code -> internal error code mapping."""
from __future__ import annotations

from esign_adapter.contracts import EsignErrorCode, EsignProviderError

# Internal codes always map back to a stable HTTP status for our own API.
HTTP_STATUS_BY_CODE: dict[EsignErrorCode, int] = {
    EsignErrorCode.ESIGN_BAD_REQUEST: 400,
    EsignErrorCode.ESIGN_AUTH_FAILED: 401,
    EsignErrorCode.ESIGN_UNAVAILABLE: 503,
}


def map_http_status(status: int, *, provider_code: str | None = None,
                    provider_message: str | None = None) -> EsignErrorCode | None:
    """Map a vendor HTTP status; None means "not an error"."""
    if status in (401, 403):
        return EsignErrorCode.ESIGN_AUTH_FAILED
    if 400 <= status < 500:
        return EsignErrorCode.ESIGN_BAD_REQUEST
    if 500 <= status < 600:
        return EsignErrorCode.ESIGN_UNAVAILABLE
    if status >= 600:
        return EsignErrorCode.ESIGN_UNAVAILABLE
    return None


def error_for_status(status: int, *, provider_code: str | None = None,
                     provider_message: str | None = None,
                     attempts: int = 1) -> EsignProviderError | None:
    code = map_http_status(status, provider_code=provider_code,
                           provider_message=provider_message)
    if code is None:
        return None
    return EsignProviderError(
        code,
        f"provider returned HTTP {status}",
        http_status=status,
        provider_code=provider_code,
        provider_message=provider_message,
        retriable=code is EsignErrorCode.ESIGN_UNAVAILABLE,
        attempts=attempts,
    )


def unavailable(message: str, *, exception: str | None = None,
                attempts: int = 1) -> EsignProviderError:
    return EsignProviderError(
        EsignErrorCode.ESIGN_UNAVAILABLE,
        message,
        provider_message=exception,
        retriable=True,
        attempts=attempts,
    )
