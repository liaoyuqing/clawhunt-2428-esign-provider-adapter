"""Runtime configuration. Secrets come from environment variables only."""
from __future__ import annotations

import os
from dataclasses import dataclass

from esign_adapter.contracts import EsignErrorCode, EsignProviderError

DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_MAX_RETRIES = 3


class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class EsignSettings:
    provider: str
    app_id: str
    app_secret: str
    base_url: str
    callback_secret: str
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    max_retries: int = DEFAULT_MAX_RETRIES

    @property
    def is_mock(self) -> bool:
        return self.provider.strip().lower() == "mock"

    def require_remote(self) -> None:
        """A remote vendor needs all four remote settings."""
        missing = [
            key
            for key, value in (
                ("ESIGN_APP_ID", self.app_id),
                ("ESIGN_APP_SECRET", self.app_secret),
                ("ESIGN_BASE_URL", self.base_url),
            )
            if not value
        ]
        if missing:
            raise ConfigError("missing environment variables: " + ", ".join(missing))


def load_settings(environ: dict[str, str] | None = None) -> EsignSettings:
    env = os.environ if environ is None else environ
    provider = (env.get("ESIGN_PROVIDER") or "mock").strip()
    return EsignSettings(
        provider=provider,
        app_id=env.get("ESIGN_APP_ID", ""),
        app_secret=env.get("ESIGN_APP_SECRET", ""),
        base_url=env.get("ESIGN_BASE_URL", ""),
        callback_secret=env.get("ESIGN_CALLBACK_SECRET", ""),
        timeout_seconds=float(env.get("ESIGN_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS)),
        max_retries=int(env.get("ESIGN_MAX_RETRIES", DEFAULT_MAX_RETRIES)),
    )


def callback_secret_required(settings: EsignSettings) -> str:
    secret = settings.callback_secret
    if not secret:
        raise EsignProviderError(
            EsignErrorCode.ESIGN_AUTH_FAILED,
            "ESIGN_CALLBACK_SECRET is not configured",
            http_status=500,
        )
    return secret
