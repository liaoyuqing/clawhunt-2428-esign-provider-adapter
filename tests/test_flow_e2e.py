"""AC1: full mock flow create -> view -> sign -> complete -> download."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from esign_adapter.contracts import EsignFlowStatus, SignerStatus

CALLBACK = "http://callback.receiver/api/esign/callbacks"


def _create(provider, signers, sign_fields, expire_at):
    return provider.create_flow("demo/contract-001.pdf", signers, sign_fields, CALLBACK, expire_at)


def test_full_flow_steps(provider, signers, sign_fields, expire_at, recorder):
    created = _create(provider, signers, sign_fields, expire_at)
    assert created.flow_id.startswith("mockflow_")
    assert created.status is EsignFlowStatus.SENT

    state = provider.get_flow(created.flow_id)
    assert state.status is EsignFlowStatus.SENT
    assert [s.status for s in state.signers] == [SignerStatus.PENDING, SignerStatus.PENDING]

    view = provider.advance(created.flow_id, "view", signer_id="s1")
    assert view["flow_status"] == "in_progress"
    assert [e["type"] for e in view["events"]] == ["signer_viewed"]

    sign = provider.advance(created.flow_id, "sign", signer_id="s1")
    assert [e["type"] for e in sign["events"]] == ["signer_signed"]
    mid = provider.get_flow(created.flow_id)
    assert mid.status is EsignFlowStatus.IN_PROGRESS
    assert mid.signers[0].status is SignerStatus.SIGNED
    assert mid.signers[0].signed_at is not None
    assert mid.signers[1].status is SignerStatus.PENDING

    last = provider.advance(created.flow_id, "sign", signer_id="s2")
    assert [e["type"] for e in last["events"]] == ["signer_signed", "flow_completed"]
    final = provider.get_flow(created.flow_id)
    assert final.status is EsignFlowStatus.COMPLETED
    assert {s.status for s in final.signers} == {SignerStatus.SIGNED}

    signed = provider.download_signed(created.flow_id)
    text = signed.content.decode("utf-8")
    assert f"flow_id={created.flow_id}" in text
    assert "s1 会员甲" in text and "s2 会员乙" in text
    assert signed.content_type.startswith("text/plain")
    assert len(recorder.requests) == 4
    types = [e["type"] for e in recorder.events()]
    assert types == ["signer_viewed", "signer_signed", "signer_signed", "flow_completed"]


def test_callback_headers_carry_a_valid_signature(provider, signers, sign_fields, expire_at,
                                                  recorder):
    created = _create(provider, signers, sign_fields, expire_at)
    provider.advance(created.flow_id, "view")
    request = recorder.requests[0]
    event = provider.verify_callback(dict(request.headers.items()), recorder.bodies[0])
    assert event.flow_id == created.flow_id
    assert event.signer_id == "s1"
    assert event.type.value == "signer_viewed"
    assert event.event_id.startswith("evt_")


def test_download_before_completion_is_rejected(provider, signers, sign_fields, expire_at):
    created = _create(provider, signers, sign_fields, expire_at)
    with pytest.raises(Exception) as info:
        provider.download_signed(created.flow_id)
    assert getattr(info.value, "code", None) == "ESIGN_BAD_REQUEST"
    assert info.value.http_status == 409


def test_cancel_and_urge(provider, signers, sign_fields, expire_at):
    created = _create(provider, signers, sign_fields, expire_at)
    provider.urge(created.flow_id, "s1")
    assert provider.callbacks_sent[-1]["kind"] == "urge"
    provider.cancel_flow(created.flow_id, "会员取消")
    assert provider.get_flow(created.flow_id).status is EsignFlowStatus.CANCELLED
    with pytest.raises(Exception):
        provider.cancel_flow(created.flow_id, "again")


def test_flow_expires_by_time(provider, signers, sign_fields):
    created = _create(provider, signers, sign_fields,
                      datetime.now(timezone.utc) - timedelta(minutes=1))
    assert provider.get_flow(created.flow_id).status is EsignFlowStatus.EXPIRED


def test_unknown_flow_is_bad_request(provider):
    with pytest.raises(Exception) as info:
        provider.get_flow("mockflow_missing")
    assert getattr(info.value, "code", None) == "ESIGN_BAD_REQUEST"
    assert info.value.http_status == 404


def test_get_flow_json_shape(provider, signers, sign_fields, expire_at):
    created = _create(provider, signers, sign_fields, expire_at)
    payload = json.loads(provider.get_flow(created.flow_id).model_dump_json())
    assert set(payload) >= {"flow_id", "status", "signers", "created_at"}
    assert set(payload["signers"][0]) >= {"signer_id", "status", "signed_at"}