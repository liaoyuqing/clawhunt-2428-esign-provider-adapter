"""AC4: no vendor domain in the code; base URL only from the environment."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from esign_adapter.config import ConfigError, load_settings
from esign_adapter.providers.http import HttpEsignProvider
from esign_adapter.providers.registry import build_provider

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "esign_adapter"

# Hosts that are never allowed to be hard coded in the adapter package.
FORBIDDEN_HOSTS = ("esign.cn", "esign.aliyun", "docusign", "hellosign", "dropbox.com",
                   "adobe.com", "onespan", "eversign", "signnow")
URL_LITERAL = re.compile(r"https?://([A-Za-z0-9.-]+)")


def _python_sources():
    return sorted(PACKAGE.rglob("*.py"))


def test_no_url_literal_in_adapter_package():
    offenders = []
    for path in _python_sources():
        text = path.read_text(encoding="utf-8")
        for match in URL_LITERAL.finditer(text):
            offenders.append(f"{path.relative_to(ROOT).as_posix()}: {match.group(0)}")
    assert offenders == [], offenders


def test_no_vendor_domain_anywhere_in_package():
    offenders = []
    for path in _python_sources():
        text = path.read_text(encoding="utf-8").lower()
        for host in FORBIDDEN_HOSTS:
            if host in text:
                offenders.append(f"{path.relative_to(ROOT).as_posix()}: {host}")
    assert offenders == [], offenders


def test_settings_come_from_environment():
    env = {
        "ESIGN_PROVIDER": "vendor-a",
        "ESIGN_APP_ID": "app-id-from-env",
        "ESIGN_APP_SECRET": "secret-from-env",
        "ESIGN_BASE_URL": "https://esign.internal.example/v2",
        "ESIGN_CALLBACK_SECRET": "cb-from-env",
    }
    settings = load_settings(env)
    assert settings.provider == "vendor-a"
    assert settings.base_url == "https://esign.internal.example/v2"
    assert settings.timeout_seconds == 10.0
    assert settings.max_retries == 3
    provider = HttpEsignProvider(settings)
    assert provider._url("/flows") == "https://esign.internal.example/v2/vendor-a/flows"


def test_missing_base_url_for_remote_provider_fails_fast():
    settings = load_settings({"ESIGN_PROVIDER": "vendor-a", "ESIGN_APP_ID": "id",
                              "ESIGN_APP_SECRET": "s"})
    with pytest.raises(ConfigError):
        build_provider(settings, None)


def test_mock_provider_selected_by_default():
    settings = load_settings({})
    assert settings.provider == "mock"
    assert settings.is_mock is True


def test_api_env_files_do_not_hardcode_hosts():
    for name in (".env.example",):
        path = ROOT / name
        if path.exists():
            text = path.read_text(encoding="utf-8")
            base_line = next(line for line in text.splitlines()
                             if line.startswith("ESIGN_BASE_URL"))
            assert "configure-the-in-country-endpoint" in base_line
