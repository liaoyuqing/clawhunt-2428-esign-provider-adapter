"""verify_callback: HMAC-SHA256 signature, timestamp window, replay guard."""
from __future__ import annotations

import json
import logging
import time

import pytest

from esign_adapter.contracts import EsignEventType
from esign_adapter.providers.mock import MockEsignProvider
from esign_adapter.security import ReplayGuard, compute_signature, sign_headers

BODY = {"event_id": "evt_1", "flow_id": "mockflow_x", "type": "signer_signed",
        "signer_id": "s1", "occurred_at": "2026-12-01T10:00:00+08:00"}
RAW = json.dumps(BODY, ensure_ascii=False).encode("utf-8")


SIGNING_KEY = "cb-key-for-unit-tests"
def _provider(key=SIGNING_KEY):
    return MockEsignProvider(lambda: None, callback_secret=SIGNING_KEY)


def test_valid_signature_returns_normalised_event():
    provider = _provider()
    headers = sign_headers(SIGNING_KEY, RAW, event_id="evt_1")
    event = provider.verify_callback(headers, RAW)
    assert isinstance(event.type, EsignEventType)
    assert event.type is EsignEventType.SIGNER_SIGNED
    assert event.event_id == "evt_1" and event.flow_id == "mockflow_x"
    assert event.signer_id == "s1"
    assert event.occurred_at.isoformat() == "2026-12-01T10:00:00+08:00"


def test_tampered_body_is_rejected():
    headers = sign_headers(SIGNING_KEY, RAW)
    with pytest.raises(Exception) as info:
        _provider().verify_callback(headers, RAW.replace(b"s1", b"s2"))
    assert getattr(info.value, "code", None) == "ESIGN_AUTH_FAILED"


def test_wrong_key_is_rejected():
    headers = sign_headers("a-different-key", RAW)
    with pytest.raises(Exception) as info:
        _provider().verify_callback(headers, RAW)
    assert getattr(info.value, "code", None) == "ESIGN_AUTH_FAILED"


def test_stale_timestamp_is_rejected_as_replay():
    stale = int(time.time()) - 3600
    headers = sign_headers(SIGNING_KEY, RAW, timestamp=stale)
    with pytest.raises(Exception) as info:
        _provider().verify_callback(headers, RAW)
    assert getattr(info.value, "code", None) == "ESIGN_AUTH_FAILED"
    assert "skew_seconds=" in (info.value.provider_message or "")


def test_missing_headers_are_rejected():
    with pytest.raises(Exception) as info:
        _provider().verify_callback({}, RAW)
    assert getattr(info.value, "code", None) == "ESIGN_AUTH_FAILED"


def test_signature_is_hmac_sha256_hex():
    sig = compute_signature(SIGNING_KEY, "1700000000", b"payload")
    assert len(sig) == 64
    assert compute_signature(SIGNING_KEY, "1700000000", b"payload") == sig
    assert compute_signature(SIGNING_KEY, "1700000001", b"payload") != sig


def test_replay_guard_detects_repeats():
    guard = ReplayGuard(ttl_seconds=60)
    assert guard.seen("evt_1", "sig", now=1000.0) is False
    assert guard.seen("evt_1", "sig", now=1001.0) is True
    assert guard.seen("evt_1", "sig", now=1100.0) is False


def test_callback_api_rejects_forgery(engine, settings, log_stream):
    from fastapi.testclient import TestClient
    from esign_adapter.api.app import create_app
    app = create_app("dev", engine=engine, settings=settings)
    client = TestClient(app)
    response = client.post("/api/esign/callbacks", content=RAW,
                           headers={"content-type": "application/json"})
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "ESIGN_AUTH_FAILED"
