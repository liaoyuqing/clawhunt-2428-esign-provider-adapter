"""Shared fixtures: SQLite engine, mock provider, signed-callback receiver."""
from __future__ import annotations

import io
import json
import logging
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy.pool import StaticPool
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from esign_adapter.config import EsignSettings
from esign_adapter.contracts import Signer, SignField
from esign_adapter.db import Base
from esign_adapter.logging_setup import configure_logging
from esign_adapter.providers.mock import MockEsignProvider

CALLBACK_SECRET = "test-callback-secret"


@pytest.fixture()
def engine():
    # Import every model before create_all so no table is missed.
    import esign_adapter.db as _db  # noqa: F401
    engine = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    yield engine
    Base.metadata.drop_all(engine)
    engine.dispose()


@pytest.fixture()
def session_factory(engine):
    return sessionmaker(bind=engine, expire_on_commit=False, class_=Session)


class CallbackRecorder:
    """Captures the signed callbacks the mock posts to the flow callback_url."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.bodies: list[bytes] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        self.bodies.append(request.content)
        return httpx.Response(200, json={"ok": True})

    @property
    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handler))

    def events(self) -> list[dict]:
        return [json.loads(body.decode("utf-8")) for body in self.bodies]


@pytest.fixture()
def recorder():
    return CallbackRecorder()


@pytest.fixture()
def provider(session_factory, recorder):
    return MockEsignProvider(session_factory, callback_secret=CALLBACK_SECRET,
                             callback_client=recorder.client)


@pytest.fixture()
def signers() -> list[Signer]:
    return [
        Signer(signer_id="s1", name="会员甲", mobile="13800001111",
               id_number="110101199003071234"),
        Signer(signer_id="s2", name="会员乙", mobile="13900002222",
               id_number="310101199508122345"),
    ]


@pytest.fixture()
def sign_fields() -> list[SignField]:
    return [SignField(signer_id="s1", page=1, x=100, y=200, width=120, height=48),
            SignField(signer_id="s2", page=2, x=100, y=200, width=120, height=48)]


@pytest.fixture()
def expire_at() -> datetime:
    return datetime.now(timezone.utc) + timedelta(days=7)


@pytest.fixture()
def settings() -> EsignSettings:
    return EsignSettings(provider="mock", app_id="app-id-demo", app_secret="app-secret-demo",
                         base_url="", callback_secret=CALLBACK_SECRET)


@pytest.fixture()
def log_stream():
    buffer = io.StringIO()
    configure_logging(buffer, level=logging.DEBUG)
    yield buffer
    configure_logging(None)

def app_logger(stream) -> logging.Logger:
    """Logger bound to the same stream as the log_stream fixture."""
    return logging.getLogger("esign")