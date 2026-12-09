"""Reference HTTP provider for a domestic vendor (onboarding template).

This class is the *pattern* the core team copies when a real vendor is
chosen: endpoint paths and payload keys are configurable, the base URL is
environment driven, and the transport rules (10s timeout, retry only for
query calls, PII redaction) live in :mod:`esign_adapter.transport`.
"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone

from esign_adapter.config import EsignSettings
from esign_adapter.contracts import (
    CreateFlowResult,
    EsignErrorCode,
    EsignEvent,
    EsignEventType,
    EsignFlowStatus,
    EsignProviderError,
    FlowState,
    SignedFile,
    Signer,
    SignerState,
    SignerStatus,
    SignField,
)
from esign_adapter.security import SIGNATURE_HEADER, TIMESTAMP_HEADER, check_signature
from esign_adapter.transport import HttpTransport, TransportPolicy


class HttpEsignProvider:
    """Vendor agnostic REST provider; ``provider_key`` selects the path prefix."""

    name = "http"

    def __init__(self, settings: EsignSettings, *,
                 provider_key: str | None = None,
                 transport: HttpTransport | None = None) -> None:
        settings.require_remote()
        self.settings = settings
        self.provider_key = (provider_key or settings.provider).strip().lower()
        self.base_url = settings.base_url.rstrip("/")
        self.transport = transport or HttpTransport(TransportPolicy(
            timeout_seconds=settings.timeout_seconds, max_retries=settings.max_retries))

    # -- helpers --------------------------------------------------------
    def _url(self, path: str) -> str:
        return f"{self.base_url}/{self.provider_key}{path}"

    def _headers(self) -> dict[str, str]:
        return {
            "content-type": "application/json",
            "x-app-id": self.settings.app_id,
            "x-app-secret": self.settings.app_secret,
        }

    def _iso(self, value: datetime | None) -> str | None:
        if value is None:
            return None
        return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).isoformat()

    # -- contract -------------------------------------------------------
    def create_flow(self, file_key: str, signers: list[Signer], sign_fields: list[SignField],
                    callback_url: str, expire_at: datetime | None = None) -> CreateFlowResult:
        body = {
            "file_key": file_key,
            "signers": [s.model_dump() for s in signers],
            "sign_fields": [f.model_dump() for f in sign_fields],
            "callback_url": callback_url,
            "expire_at": self._iso(expire_at),
        }
        data = self.transport.request("create_flow", "POST", self._url("/flows"),
                                      json_body=body, headers=self._headers())
        try:
            return CreateFlowResult(flow_id=data["flow_id"],
                                    status=EsignFlowStatus(data.get("status", "sent")))
        except (KeyError, ValueError) as exc:
            raise EsignProviderError(EsignErrorCode.ESIGN_UNAVAILABLE,
                                     "vendor response is missing flow_id") from exc

    def get_flow(self, flow_id: str) -> FlowState:
        data = self.transport.request("get_flow", "GET", self._url(f"/flows/{flow_id}"),
                                      headers=self._headers())
        try:
            return FlowState(
                flow_id=data["flow_id"],
                status=EsignFlowStatus(data["status"]),
                expire_at=data.get("expire_at"),
                signers=[SignerState(signer_id=s["signer_id"],
                                     status=SignerStatus(s["status"]),
                                     signed_at=s.get("signed_at"))
                         for s in data.get("signers", [])],
            )
        except (KeyError, ValueError) as exc:
            raise EsignProviderError(EsignErrorCode.ESIGN_UNAVAILABLE,
                                     "vendor flow payload is malformed") from exc

    def download_signed(self, flow_id: str) -> SignedFile:
        content = self.transport.request("download_signed", "GET",
                                         self._url(f"/flows/{flow_id}/file"),
                                         headers=self._headers(), expect_bytes=True)
        return SignedFile(flow_id=flow_id, filename=f"{flow_id}_signed.pdf",
                          content_type="application/pdf", content=content)

    def cancel_flow(self, flow_id: str, reason: str) -> None:
        self.transport.request("cancel_flow", "POST",
                               self._url(f"/flows/{flow_id}/cancel"),
                               json_body={"reason": reason}, headers=self._headers())

    def urge(self, flow_id: str, signer_id: str) -> None:
        self.transport.request("urge", "POST",
                               self._url(f"/flows/{flow_id}/signers/{signer_id}/urge"),
                               json_body={}, headers=self._headers())

    def verify_callback(self, headers: Mapping[str, str], raw_body: bytes) -> EsignEvent:
        import json
        check_signature(self.settings.callback_secret, headers, raw_body)
        data = json.loads(raw_body.decode("utf-8"))
        return EsignEvent(event_id=str(data["event_id"]), flow_id=str(data["flow_id"]),
                          type=EsignEventType(data["type"]),
                          signer_id=data.get("signer_id"),
                          occurred_at=datetime.fromisoformat(str(data["occurred_at"])))

    @property
    def last_signature_headers(self) -> tuple[str, str]:
        return SIGNATURE_HEADER, TIMESTAMP_HEADER
