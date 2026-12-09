"""AC1 part 1: the contract is stable and the mock satisfies it."""
from __future__ import annotations

import inspect
import typing

from esign_adapter.provider import member_names


from esign_adapter import EsignProvider, MockEsignProvider
from esign_adapter.providers.http import HttpEsignProvider

EXPECTED = {
    "create_flow": ["file_key", "signers", "sign_fields", "callback_url", "expire_at"],
    "get_flow": ["flow_id"],
    "download_signed": ["flow_id"],
    "cancel_flow": ["flow_id", "reason"],
    "urge": ["flow_id", "signer_id"],
    "verify_callback": ["headers", "raw_body"],
}


def test_protocol_declares_the_six_methods():
    members = getattr(typing, "get_protocol_members", None)
    declared = tuple(members(EsignProvider) if members else member_names(EsignProvider))
    assert len(declared) >= 7
    assert set(EXPECTED) | {"name"} <= set(declared)
    assert sorted(declared) == sorted(list(EXPECTED) + ["name"]), declared


def test_mock_and_http_provider_expose_every_method():
    for cls in (MockEsignProvider, HttpEsignProvider):
        for method in EXPECTED:
            assert callable(getattr(cls, method, None)), (cls.__name__, method)


def test_method_signatures_match_the_requirement():
    for cls in (MockEsignProvider, HttpEsignProvider):
        for method, params in EXPECTED.items():
            sig = inspect.signature(getattr(cls, method))
            names = [p for p in sig.parameters if p != "self"]
            assert names[:len(params)] == params, (cls.__name__, method, names)


def test_mock_is_a_protocol_instance():
    class _SessionFactoryStub:
        def __call__(self, *a, **k):
            raise AssertionError("session factory must not be called at construction")

    instance = MockEsignProvider(_SessionFactoryStub())
    assert isinstance(instance, EsignProvider)