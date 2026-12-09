"""ASGI entry point: uvicorn esign_adapter.main:app"""
from __future__ import annotations

from esign_adapter.api.app import create_app
from esign_adapter.logging_setup import configure_logging

configure_logging()
app = create_app()
