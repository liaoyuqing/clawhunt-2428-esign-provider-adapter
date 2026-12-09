"""Pydantic request/response models for the public API."""
from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field

from esign_adapter.contracts import EsignEventType, Signer, SignField


class CreateFlowRequest(BaseModel):
    file_key: str = Field(min_length=1, max_length=255)
    signers: list[Signer] = Field(min_length=1)
    sign_fields: list[SignField] = Field(default_factory=list)
    callback_url: str = Field(min_length=1, max_length=500)
    expire_at: datetime | None = None


class CreateFlowResponse(BaseModel):
    flow_id: str
    status: str


class CancelFlowRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=200)


class CallbackAck(BaseModel):
    accepted: bool
    duplicate: bool = False
    event_id: str
    flow_id: str
    type: EsignEventType
