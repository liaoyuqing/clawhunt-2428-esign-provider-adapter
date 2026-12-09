"""Stable e-sign provider contract.

Every provider implementation (mock or a real domestic e-sign vendor) must
satisfy the :class:`~esign_adapter.provider.EsignProvider` protocol.  The
business code depends only on the types defined in this module, so wiring a
new vendor means adding one implementation class, nothing else.
"""
from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

FlowId = Annotated[str, Field(min_length=1, max_length=64)]
SignerId = Annotated[str, Field(min_length=1, max_length=64)]
FileKey = Annotated[str, Field(min_length=1, max_length=255)]


class EsignEventType(StrEnum):
    """The six event types the platform accepts. Nothing else is relayed."""

    SIGNER_VIEWED = "signer_viewed"
    SIGNER_SIGNED = "signer_signed"
    SIGNER_REJECTED = "signer_rejected"
    FLOW_COMPLETED = "flow_completed"
    FLOW_EXPIRED = "flow_expired"
    FLOW_CANCELLED = "flow_cancelled"


FLOW_TERMINAL_TYPES = frozenset(
    {
        EsignEventType.FLOW_COMPLETED,
        EsignEventType.FLOW_EXPIRED,
        EsignEventType.FLOW_CANCELLED,
    }
)


class EsignFlowStatus(StrEnum):
    DRAFT = "draft"
    SENT = "sent"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    REJECTED = "rejected"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


class SignerStatus(StrEnum):
    PENDING = "pending"
    VIEWED = "viewed"
    SIGNED = "signed"
    REJECTED = "rejected"


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", use_enum_values=False)


class Signer(_Model):
    """A participant of the signing flow."""

    signer_id: SignerId
    name: Annotated[str, Field(min_length=1, max_length=64)]
    mobile: Annotated[str, Field(min_length=1, max_length=32)]
    id_number: Annotated[str, Field(min_length=1, max_length=64)] = ""
    email: str = ""


class SignField(_Model):
    """A signature slot inside the document of a flow."""

    signer_id: SignerId
    page: Annotated[int, Field(ge=1)]
    x: Annotated[float, Field(ge=0)]
    y: Annotated[float, Field(ge=0)]
    width: Annotated[float, Field(gt=0)]
    height: Annotated[float, Field(gt=0)]
    field_type: Literal["signature", "seal", "date"] = "signature"


class CreateFlowResult(_Model):
    flow_id: FlowId
    status: EsignFlowStatus


class SignerState(_Model):
    signer_id: SignerId
    status: SignerStatus
    signed_at: datetime | None = None
    updated_at: datetime | None = None


class FlowState(_Model):
    """Whole-flow state plus the state of every signer."""

    flow_id: FlowId
    status: EsignFlowStatus
    created_at: datetime | None = None
    expire_at: datetime | None = None
    signers: list[SignerState] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_duplicates(self) -> "FlowState":
        ids = [s.signer_id for s in self.signers]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate signer_id in flow state")
        return self


class SignedFile(_Model):
    """Content of the signed document returned by download_signed."""

    model_config = ConfigDict(extra="forbid", use_enum_values=False, arbitrary_types_allowed=True)

    flow_id: FlowId
    filename: str
    content_type: str
    content: bytes
    sha256_prefix: str | None = None


class EsignEvent(_Model):
    """Normalised provider callback, the only shape the business layer sees."""

    event_id: Annotated[str, Field(min_length=1, max_length=128)]
    flow_id: FlowId
    type: EsignEventType
    signer_id: str | None = None
    occurred_at: datetime


class EsignErrorCode(StrEnum):
    ESIGN_BAD_REQUEST = "ESIGN_BAD_REQUEST"
    ESIGN_UNAVAILABLE = "ESIGN_UNAVAILABLE"
    ESIGN_AUTH_FAILED = "ESIGN_AUTH_FAILED"


class EsignProviderError(Exception):
    """One internal error code, mapped from the vendor's own error codes."""

    def __init__(
        self,
        code: EsignErrorCode,
        message: str,
        *,
        http_status: int | None = None,
        provider_code: str | None = None,
        provider_message: str | None = None,
        retriable: bool = False,
        attempts: int = 1,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status
        self.provider_code = provider_code
        self.provider_message = provider_message
        self.retriable = retriable
        self.attempts = attempts

    def to_dict(self) -> dict[str, object]:
        return {
            "code": str(self.code),
            "message": self.message,
            "http_status": self.http_status,
            "provider_code": self.provider_code,
            "attempts": self.attempts,
        }