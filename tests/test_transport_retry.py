"""Retry policy: 10s timeout, query-only retry, at most 3 attempts, error mapping."""
from __future__ import annotations

import httpx
import pytest

from esign_adapter.contracts import EsignErrorCode, Signer, SignField
from esign_adapter.errors import error_for_status
from esign_adapter.providers.http import HttpEsignProvider
from esign_adapter.transport import HttpTransport, TransportPolicy


class ScriptedTransport(httpx.BaseTransport):
    """Returns a scripted sequence of responses / exceptions and counts calls."""

    def __init__(self, script):
        self.script = list(script)
        self.calls = 0

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.calls += 1
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _provider(script, sleeps, policy=None):
    inner = ScriptedTransport(script)
    client = httpx.Client(transport=inner)
    transport = HttpTransport(policy or TransportPolicy(), client=client, sleep=sleeps.append)
    settings = __import__("esign_adapter.config", fromlist=["EsignSettings"]).EsignSettings(
        provider="vendor-a", app_id="app", app_secret="secret",
        base_url="https://esign.example.internal", callback_secret="cb")
    return HttpEsignProvider(settings, transport=transport), inner, transport


def test_timeout_is_ten_seconds():
    policy = TransportPolicy()
    assert policy.timeout_seconds == 10.0
    assert policy.max_retries == 3
    assert [policy.delay_for(n) for n in (1, 2, 3)] == [0.5, 1.0, 2.0]


def test_query_call_retries_three_times_then_succeeds(log_stream):
    sleeps: list[float] = []
    provider, inner, _ = _provider([
        httpx.Response(503), httpx.Response(500),
        httpx.Response(200, json={"flow_id": "f-9", "status": "sent", "signers": []}),
    ], sleeps)
    state = provider.get_flow("f-9")
    assert state.flow_id == "f-9"
    assert inner.calls == 3
    assert sleeps == [0.5, 1.0]


def test_query_call_gives_up_after_three_attempts(log_stream):
    sleeps: list[float] = []
    provider, inner, _ = _provider([httpx.Response(502) for _ in range(5)], sleeps)
    with pytest.raises(Exception) as info:
        provider.get_flow("f-1")
    assert getattr(info.value, "code", None) == "ESIGN_UNAVAILABLE"
    assert inner.calls == 3
    assert sleeps == [0.5, 1.0]


def test_timeout_exception_is_retried_for_query(log_stream):
    sleeps: list[float] = []
    provider, inner, _ = _provider([
        httpx.ReadTimeout("slow"), httpx.ConnectError("reset"),
        httpx.Response(200, content=b"%PDF-1.4 demo"),
    ], sleeps)
    content = provider.download_signed("f-2").content
    assert content.startswith(b"%PDF")
    assert inner.calls == 3


def test_write_calls_are_never_retried(log_stream):
    sleeps: list[float] = []
    provider, inner, _ = _provider([httpx.Response(503)], sleeps)
    with pytest.raises(Exception) as info:
        provider.create_flow("demo/a.pdf", [Signer(signer_id="s1", name="甲", mobile="13800001111")],
                             [SignField(signer_id="s1", page=1, x=0, y=0, width=10, height=10)],
                             "http://callback.receiver/api/esign/callbacks")
    assert getattr(info.value, "code", None) == "ESIGN_UNAVAILABLE"
    assert inner.calls == 1
    assert sleeps == []


@pytest.mark.parametrize("status,expected", [
    (400, "ESIGN_BAD_REQUEST"), (404, "ESIGN_BAD_REQUEST"), (409, "ESIGN_BAD_REQUEST"),
    (422, "ESIGN_BAD_REQUEST"), (401, "ESIGN_AUTH_FAILED"), (403, "ESIGN_AUTH_FAILED"),
    (500, "ESIGN_UNAVAILABLE"), (503, "ESIGN_UNAVAILABLE"), (504, "ESIGN_UNAVAILABLE"),
])
def test_status_mapping(status, expected):
    error = error_for_status(status)
    assert error is not None and error.code == expected
    assert error_for_status(200) is None and error_for_status(204) is None


def test_auth_failure_is_not_retried(log_stream):
    sleeps: list[float] = []
    provider, inner, _ = _provider([httpx.Response(401)], sleeps)
    with pytest.raises(Exception) as info:
        provider.get_flow("f-3")
    assert getattr(info.value, "code", None) == "ESIGN_AUTH_FAILED"
    assert inner.calls == 1


def test_bad_request_is_not_retried(log_stream):
    sleeps: list[float] = []
    provider, inner, _ = _provider([httpx.Response(400)], sleeps)
    with pytest.raises(Exception) as info:
        provider.get_flow("f-4")
    assert getattr(info.value, "code", None) == "ESIGN_BAD_REQUEST"
    assert inner.calls == 1
