"""E-sign provider adapter (stable contract + local mock implementation)."""
from esign_adapter.contracts import (
    CreateFlowResult,
    EsignErrorCode,
    EsignEvent,
    EsignEventType,
    EsignFlowStatus,
    EsignProviderError,
    FlowState,
    SignedFile,
    Signer,
    SignerState,
    SignerStatus,
    SignField,
)
from esign_adapter.provider import EsignProvider
from esign_adapter.providers.mock import MockEsignProvider

__version__ = "1.0.0"

__all__ = [
    "CreateFlowResult", "EsignErrorCode", "EsignEvent", "EsignEventType",
    "EsignFlowStatus", "EsignProvider", "EsignProviderError", "FlowState",
    "MockEsignProvider", "SignedFile", "Signer", "SignerState", "SignerStatus",
    "SignField",
]
