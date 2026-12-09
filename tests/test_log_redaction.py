"""AC3: phone numbers never reach the log output."""
from __future__ import annotations

import json
import logging
import re

import httpx
import pytest

from esign_adapter.api.app import create_app
from esign_adapter.logging_setup import RedactingJsonFormatter, configure_logging, log_event
from esign_adapter.providers.http import HttpEsignProvider
from esign_adapter.redaction import mask_id_number, mask_mobile, redact_payload, redact_text
from esign_adapter.transport import HttpTransport, TransportPolicy

MOBILE = "13800001111"
ID_NUMBER = "110101199003071234"


def _lines(stream) -> list[dict]:
    return [json.loads(line) for line in stream.getvalue().splitlines() if line.strip()]


def test_mask_helpers():
    assert mask_mobile(MOBILE) == "138****1111"
    assert mask_id_number(ID_NUMBER) == "1101**********1234"
    assert redact_text(f"手机号 {MOBILE} 证件 {ID_NUMBER}") == "手机号 138****1111 证件 1101**********1234"
    assert redact_payload({"mobile": MOBILE}) == {"mobile": "138****1111"}


def test_formatter_redacts_message_and_extra(log_stream):
    log_event("probe", f"signer mobile={MOBILE} id_number={ID_NUMBER}",
              payload={"signers": [{"mobile": MOBILE, "name": "会员甲"}]})
    raw = log_stream.getvalue()
    assert MOBILE not in raw
    assert ID_NUMBER not in raw
    record = _lines(log_stream)[-1]
    assert record["payload"]["signers"][0]["mobile"] == "138****1111"
    assert "138****1111" in record["message"]


def test_exception_text_is_redacted():
    formatter = RedactingJsonFormatter()
    try:
        raise ValueError(f"bad mobile {MOBILE}")
    except ValueError:
        import sys
        record = logging.getLogger("probe").makeRecord(
            "probe", logging.ERROR, __file__, 1, "boom", (), sys.exc_info())
    out = formatter.format(record)
    assert MOBILE not in out
    assert "138****1111" in out


def test_provider_request_logs_are_redacted(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"flow_id": "f-1", "status": "sent"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    transport = HttpTransport(TransportPolicy(), client=client, sleep=lambda _: None)
    buffer = __import__("io").StringIO()
    configure_logging(buffer)
    try:
        provider = HttpEsignProvider(
            __import__("esign_adapter.config", fromlist=["EsignSettings"]).EsignSettings(
                provider="vendor-a", app_id="app", app_secret="secret",
                base_url="https://esign.example.internal", callback_secret="cb"),
            transport=transport)
        from esign_adapter.contracts import Signer, SignField
        provider.create_flow(
            "demo/a.pdf",
            [Signer(signer_id="s1", name="会员甲", mobile=MOBILE, id_number=ID_NUMBER)],
            [SignField(signer_id="s1", page=1, x=1, y=2, width=3, height=4)],
            "http://callback.receiver/api/esign/callbacks")
    finally:
        configure_logging(None)
    raw = buffer.getvalue()
    assert MOBILE not in raw
    assert ID_NUMBER not in raw
    assert "138****1111" in raw
    assert "1101**********1234" in raw
    assert "app-secret" not in raw and "secret" not in raw.replace("callback_secret", "")


def test_api_flow_logs_never_contain_mobile(engine, settings, recorder, log_stream):
    app = create_app("dev", engine=engine, settings=settings)
    from fastapi.testclient import TestClient
    client = TestClient(app)
    body = {
        "file_key": "demo/contract-003.pdf",
        "signers": [{"signer_id": "s1", "name": "会员甲", "mobile": MOBILE,
                     "id_number": ID_NUMBER}],
        "sign_fields": [],
        "callback_url": "http://esign.local/api/esign/callbacks",
    }
    flow_id = client.post("/api/esign/flows", json=body).json()["flow_id"]
    client.post(f"/api/dev/esign/mock/{flow_id}/advance", json={"step": "view"})
    client.post(f"/api/dev/esign/mock/{flow_id}/advance", json={"step": "sign"})
    client.get(f"/api/esign/flows/{flow_id}/signed-file")
    lines = _lines(log_stream)
    assert lines, "expected log lines"
    raw = log_stream.getvalue()
    assert not re.search(r"(?<!\d)" + MOBILE + r"(?!\d)", raw)
    assert ID_NUMBER not in raw
    events = {line.get("event") for line in lines}
    assert {"mock_flow_created", "mock_flow_advanced", "callback_received"} <= events
