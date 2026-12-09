"""AC2: the developer advance endpoint exists in dev and is a 404 in prod."""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from esign_adapter.api.app import create_app

from conftest import app_logger

PATH_TEMPLATE = "/api/dev/esign/mock/{flow_id}/advance"


def _create_flow(client: TestClient) -> str:
    body = {
        "file_key": "demo/contract-002.pdf",
        "signers": [{"signer_id": "s1", "name": "会员甲", "mobile": "13800001111",
                     "id_number": "110101199003071234"}],
        "sign_fields": [{"signer_id": "s1", "page": 1, "x": 10, "y": 20,
                         "width": 100, "height": 40}],
        "callback_url": "http://callback.receiver/api/esign/callbacks",
    }
    response = client.post("/api/esign/flows", json=body)
    assert response.status_code == 200, response.text
    return response.json()["flow_id"]


def test_dev_env_registers_the_endpoint(engine, settings, recorder, log_stream):
    app = create_app("dev", engine=engine, settings=settings)
    app.state.provider._callback_client = recorder.client
    client = TestClient(app)
    paths = {route.path for route in app.routes if hasattr(route, "path")}
    assert PATH_TEMPLATE in paths
    flow_id = _create_flow(client)
    response = client.post(PATH_TEMPLATE.format(flow_id=flow_id), json={"step": "view"})
    assert response.status_code == 200, response.text
    assert response.json()["events"][0]["type"] == "signer_viewed"
    assert response.json()["callbacks"][0]["status_code"] == 200


@pytest.mark.parametrize("app_env", ["prod", "staging", "Production"])
def test_prod_env_returns_404(app_env, engine, settings, recorder, log_stream):
    app = create_app(app_env, engine=engine, settings=settings)
    client = TestClient(app)
    paths = {route.path for route in app.routes if hasattr(route, "path")}
    assert PATH_TEMPLATE not in paths
    response = client.post(PATH_TEMPLATE.format(flow_id="mockflow_any"),
                           json={"step": "view"})
    assert response.status_code == 404, response.json()
    assert "detail" in response.json()
    listed = log_stream.getvalue()
    assert "developer mock endpoint NOT registered" in listed


def test_dev_advance_full_cycle_through_http(engine, settings, recorder, log_stream):
    app = create_app("dev", engine=engine, settings=settings)
    client = TestClient(app)
    flow_id = _create_flow(client)
    for step in ("view", "sign"):
        response = client.post(PATH_TEMPLATE.format(flow_id=flow_id), json={"step": step})
        assert response.status_code == 200, response.text
    state = client.get(f"/api/esign/flows/{flow_id}").json()
    assert state["status"] == "completed"
    signed = client.get(f"/api/esign/flows/{flow_id}/signed-file")
    assert signed.status_code == 200
    assert flow_id.encode() in signed.content
    callbacks = client.get(f"/api/dev/esign/mock/{flow_id}/callbacks").json()["callbacks"]
    assert [c["status_code"] for c in callbacks] == [200, 200, 200]
    assert [c["type"] for c in callbacks] == ["signer_viewed", "signer_signed", "flow_completed"]


def test_unknown_step_is_bad_request_in_dev(engine, settings, recorder, log_stream):
    app = create_app("dev", engine=engine, settings=settings)
    app.state.provider._callback_client = recorder.client
    client = TestClient(app)
    flow_id = _create_flow(client)
    response = client.post(PATH_TEMPLATE.format(flow_id=flow_id), json={"step": "jump"})
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "ESIGN_BAD_REQUEST"
