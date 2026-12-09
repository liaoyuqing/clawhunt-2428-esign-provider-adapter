"""The provider contract itself (typing.Protocol, structurally checked)."""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Protocol, runtime_checkable

from esign_adapter.contracts import (
    CreateFlowResult,
    EsignEvent,
    FlowState,
    SignedFile,
    Signer,
    SignField,
)


@runtime_checkable
class EsignProvider(Protocol):
    """E-sign adapter surface used by the business layer.

    A real vendor is onboarded by writing one class that implements these six
    methods; no call site outside the adapter has to change.
    """

    name: str

    def create_flow(
        self,
        file_key: str,
        signers: list[Signer],
        sign_fields: list[SignField],
        callback_url: str,
        expire_at: datetime | None = None,
    ) -> CreateFlowResult:
        """Create a signing flow; returns its id and initial status."""

    def get_flow(self, flow_id: str) -> FlowState:
        """Whole-flow status plus every signer status."""

    def download_signed(self, flow_id: str) -> SignedFile:
        """Content of the signed document (available once completed)."""

    def cancel_flow(self, flow_id: str, reason: str) -> None:
        """Cancel a flow that has not completed yet."""

    def urge(self, flow_id: str, signer_id: str) -> None:
        """Remind one pending signer (non-idempotent, never retried)."""

    def verify_callback(self, headers: Mapping[str, str], raw_body: bytes) -> EsignEvent:
        """Validate the vendor callback signature and normalise it."""

def member_names(protocol: type) -> tuple[str, ...]:
    """Public members of a Protocol (the typing internals differ by version)."""
    skip = {"__module__", "__doc__", "__annotations__", "__dict__", "__weakref__"}
    collected: list[str] = []
    for klass in protocol.__mro__:
        if klass.__name__ in {"object", "Protocol", "Generic"}:
            continue
        names = list(klass.__dict__.keys()) + list(getattr(klass, "__annotations__", {}))
        collected.extend(n for n in names if not n.startswith("_") and n not in skip)
    return tuple(dict.fromkeys(collected))