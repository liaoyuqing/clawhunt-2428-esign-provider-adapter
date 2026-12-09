"""Public REST surface of the adapter (thin wrapper over EsignProvider)."""
from __future__ import annotations

from typing import Any
import logging


from fastapi import APIRouter, Header, Request, Response
from starlette.datastructures import Headers

from esign_adapter.api.schemas import CancelFlowRequest, CallbackAck, CreateFlowRequest, CreateFlowResponse
from esign_adapter.contracts import EsignErrorCode, EsignProviderError
from esign_adapter.logging_setup import log_event
from esign_adapter.db import Base
from esign_adapter.security import SIGNATURE_HEADER, ReplayGuard

router = APIRouter(prefix="/api/esign", tags=["esign"])
_REPLAY = ReplayGuard()


def _ensure_schema(request: Request) -> None:
    """Dev convenience: create missing tables for a sqlite database."""
    engine = request.app.state.session_factory.kw["bind"]
    if engine.dialect.name == "sqlite":
        Base.metadata.create_all(engine)


def _provider(request: Request) -> Any:
    _ensure_schema(request)
    return request.app.state.provider
    return request.app.state.provider


@router.post("/flows", response_model=CreateFlowResponse)
async def create_flow(payload: CreateFlowRequest, request: Request) -> CreateFlowResponse:
    result = _provider(request).create_flow(
        payload.file_key, payload.signers, payload.sign_fields, payload.callback_url,
        payload.expire_at)
    return CreateFlowResponse(flow_id=result.flow_id, status=str(result.status))


@router.get("/flows/{flow_id}")
async def get_flow(flow_id: str, request: Request) -> dict[str, Any]:
    state = _provider(request).get_flow(flow_id)
    return state.model_dump(mode="json")


@router.get("/flows/{flow_id}/signed-file")
async def download_signed(flow_id: str, request: Request) -> Response:
    signed = _provider(request).download_signed(flow_id)
    digest = signed.sha256_prefix
    log_event("signed_file_downloaded", f"signed file for flow {flow_id} served",
              flow_id=flow_id, payload={"sha256_prefix": digest,
                                        "size": len(signed.content)})
    headers = {"content-disposition": f'attachment; filename="{signed.filename}"',
               "x-esign-sha256-prefix": digest}
    return Response(content=signed.content, media_type=signed.content_type,
                    headers=headers)


@router.post("/flows/{flow_id}/cancel", status_code=202)
async def cancel_flow(flow_id: str, payload: CancelFlowRequest, request: Request) -> dict[str, Any]:
    _provider(request).cancel_flow(flow_id, payload.reason)
    return {"flow_id": flow_id, "cancelled": True}


@router.post("/flows/{flow_id}/signers/{signer_id}/urge", status_code=202)
async def urge(flow_id: str, signer_id: str, request: Request) -> dict[str, Any]:
    _provider(request).urge(flow_id, signer_id)
    return {"flow_id": flow_id, "signer_id": signer_id, "urged": True}


@router.post("/callbacks", response_model=CallbackAck)
async def callback(request: Request, x_esign_signature: str | None = Header(default=None)) -> Any:
    raw = await request.body()
    headers: Headers = request.headers
    provider = _provider(request)
    event = provider.verify_callback(dict(headers.items()), raw)
    logger = getattr(request.app.state, "logger", None)
    duplicate = _REPLAY.seen(event.event_id, x_esign_signature or "")
    log_event("callback_received", "callback verified", logger=logger, flow_id=event.flow_id,
              signer_id=event.signer_id,
              payload={"event_id": event.event_id, "type": str(event.type),
                       "duplicate": duplicate})
    if duplicate:
        return CallbackAck(accepted=True, duplicate=True, event_id=event.event_id,
                           flow_id=event.flow_id, type=event.type)
    return CallbackAck(accepted=True, duplicate=False, event_id=event.event_id,
                       flow_id=event.flow_id, type=event.type)



@router.get("/health")
async def health() -> dict[str, Any]:
    return {"status": "ok"}


__all__ = ["router", "SIGNATURE_HEADER", "EsignErrorCode", "EsignProviderError"]
