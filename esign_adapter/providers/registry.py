"""Provider factory: the only place that maps ESIGN_PROVIDER to a class."""
from __future__ import annotations

import logging

from sqlalchemy.orm import Session, sessionmaker

from esign_adapter.config import ConfigError, EsignSettings
from esign_adapter.provider import EsignProvider
from esign_adapter.providers.http import HttpEsignProvider
from esign_adapter.providers.mock import MockEsignProvider

logger = logging.getLogger(__name__)


def build_provider(settings: EsignSettings,
                   session_factory: sessionmaker[Session]) -> EsignProvider:
    """Return the provider selected by ESIGN_PROVIDER (unknown values fail fast)."""
    key = settings.provider.strip().lower()
    if key == "mock":
        if not settings.callback_secret:
            logger.warning("ESIGN_CALLBACK_SECRET is empty: mock callbacks cannot be signed")
        return MockEsignProvider(session_factory, callback_secret=settings.callback_secret)
    if not settings.base_url:
        raise ConfigError(
            f"ESIGN_PROVIDER={settings.provider} needs ESIGN_BASE_URL "
            "(the domestic vendor endpoint) to be configured")
    return HttpEsignProvider(settings, provider_key=key)
