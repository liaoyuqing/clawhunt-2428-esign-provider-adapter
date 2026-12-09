"""FastAPI application factory.

The developer-only mock endpoint is registered inside a conditional block,
so that with APP_ENV=prod the route does not exist at all (404, not 403).
"""
from __future__ import annotations

import httpx
import logging
import os
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from esign_adapter.api.routes import router as esign_router
from esign_adapter.api.schemas import CreateFlowRequest
from esign_adapter.config import EsignSettings, load_settings
from esign_adapter.contracts import EsignErrorCode, EsignProviderError
from esign_adapter.errors import HTTP_STATUS_BY_CODE
from esign_adapter.providers.mock import MockEsignProvider
from esign_adapter.providers.registry import build_provider
from esign_adapter.providers.mock import CallbackLander

logger = logging.getLogger("esign.api")
DEV_ENVS = {"dev"}


def create_engine_from_env() -> Any:
    url = os.environ.get("DATABASE_URL")
    if url:
        connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
        return create_engine(url, pool_pre_ping=True, connect_args=connect_args)
    return create_engine("sqlite+pysqlite:///:memory:", connect_args={"check_same_thread": False})


def create_app(app_env: str | None = None, *, engine: Any = None,
               settings: EsignSettings | None = None) -> FastAPI:
    env = (app_env if app_env is not None else os.environ.get("APP_ENV", "dev")).lower()
    settings = settings or load_settings()
    engine = engine or create_engine_from_env()
    session_factory = sessionmaker(bind=engine, expire_on_commit=False, class_=Session)
    provider = build_provider(settings, session_factory)

    app = FastAPI(title="Esign adapter", version="1.0.0")
    app.state.app_env = env
    app.state.provider = provider
    app.state.settings = settings
    app.state.session_factory = session_factory
    app.state.logger = logging.getLogger("esign")
    if isinstance(provider, MockEsignProvider):
        # A mock callback addressed at this app is delivered in-process, so the
        # local dev loop needs no real network round trip.
        lander = CallbackLander(app)
        provider._callback_client_factory = lander.client

    @app.exception_handler(EsignProviderError)
    async def _provider_error(_: Request, exc: EsignProviderError) -> JSONResponse:
        status = exc.http_status if exc.http_status and 400 <= exc.http_status < 600 \
            else HTTP_STATUS_BY_CODE.get(exc.code, 400)
        return JSONResponse(status_code=status, content={"error": exc.to_dict()})

    app.include_router(esign_router)

    if env in DEV_ENVS and isinstance(provider, MockEsignProvider):
        register_dev_routes(app, provider)
        logger.info("developer mock endpoint registered (APP_ENV=%s)", env)
    else:
        logger.info("developer mock endpoint NOT registered (APP_ENV=%s, provider=%s)",
                    env, type(provider).__name__)
    return app


def register_dev_routes(app: FastAPI, provider: MockEsignProvider) -> None:
    """Only reachable when APP_ENV=dev; prod builds never call this function."""

    @app.post("/api/dev/esign/mock/{flow_id}/advance")
    async def advance_mock_flow(flow_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        result = provider.advance(
            flow_id,
            str(payload.get("step", "")),
            signer_id=payload.get("signer_id"),
            reason=payload.get("reason"),
        )
        return result

    @app.get("/api/dev/esign/mock/{flow_id}/callbacks")
    async def list_callbacks(flow_id: str) -> dict[str, Any]:
        return {"flow_id": flow_id,
                "callbacks": [c for c in provider.callbacks_sent if c.get("flow_id") == flow_id]}

