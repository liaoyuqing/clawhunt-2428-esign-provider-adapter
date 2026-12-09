"""A new provider is one class implementing the six methods (onboarding check)."""
from __future__ import annotations

from esign_adapter import EsignProvider


class StubProvider:
    """Minimal in-memory provider used only to prove the contract is enough."""

    name = "stub"

    def __init__(self) -> None:
        self.flows: dict[str, dict] = {}

    def create_flow(self, file_key, signers, sign_fields, callback_url, expire_at=None):
        from esign_adapter.contracts import CreateFlowResult, EsignFlowStatus
        flow_id = f"stub-{len(self.flows) + 1}"
        self.flows[flow_id] = {"signers": signers, "status": EsignFlowStatus.SENT}
        return CreateFlowResult(flow_id=flow_id, status=EsignFlowStatus.SENT)

    def get_flow(self, flow_id):
        from esign_adapter.contracts import FlowState, SignerState, SignerStatus
        entry = self.flows[flow_id]
        return FlowState(flow_id=flow_id, status=entry["status"],
                         signers=[SignerState(signer_id=s.signer_id,
                                              status=SignerStatus.PENDING)
                                  for s in entry["signers"]])

    def download_signed(self, flow_id):
        raise NotImplementedError

    def cancel_flow(self, flow_id, reason):
        self.flows[flow_id]["status"] = "cancelled"

    def urge(self, flow_id, signer_id):
        return None

    def verify_callback(self, headers, raw_body):
        raise NotImplementedError


def test_stub_satisfies_protocol_and_exposes_six_methods():
    stub = StubProvider()
    assert isinstance(stub, EsignProvider)
    for name in ("create_flow", "get_flow", "download_signed", "cancel_flow",
                 "urge", "verify_callback"):
        assert callable(getattr(stub, name))


def test_swapping_providers_keeps_call_sites_unchanged():
    from esign_adapter.contracts import Signer

    def onboarding_flow(provider: EsignProvider):
        created = provider.create_flow("demo/a.pdf",
                                       [Signer(signer_id="s1", name="甲", mobile="13800001111")],
                                       [], "http://callback.receiver/cb", None)
        return provider.get_flow(created.flow_id).flow_id

    assert onboarding_flow(StubProvider()) == "stub-1"
