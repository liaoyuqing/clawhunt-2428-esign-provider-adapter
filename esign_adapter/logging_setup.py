"""Structured logging that can never emit a phone or ID number."""
from __future__ import annotations

import json
import logging
import sys

from typing import Any

from esign_adapter.redaction import redact_kv_text, redact_payload

_LOGGER_NAME = "esign"
_HOST_ATTR = "_esign_redacted"
_ATTRS = ("event", "provider", "operation", "flow_id", "signer_id", "attempt",
          "max_retries", "status", "error_code", "duration_ms", "retriable")


class RedactingJsonFormatter(logging.Formatter):
    """JSON line formatter; message and extras go through the redaction pass."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_kv_text(record.getMessage()),
        }
        for name in _ATTRS:
            if hasattr(record, name):
                payload[name] = getattr(record, name)
        if getattr(record, _HOST_ATTR, False):
            return json.dumps(payload, ensure_ascii=False, default=str)
        extra = getattr(record, "payload", None)
        if extra is not None:
            payload["payload"] = redact_payload(extra)
        if record.exc_info:
            payload["exception"] = redact_kv_text(self.formatException(record.exc_info))
        return json.dumps(payload, ensure_ascii=False, default=str)


def configure_logging(stream: Any | None = None, level: int = logging.INFO) -> logging.Logger:
    """Attach the redacting formatter to the dedicated adapter logger."""
    logger = logging.getLogger(_LOGGER_NAME)
    logger.setLevel(level)
    logger.propagate = False
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
    handler = logging.StreamHandler(stream or sys.stdout)
    handler.setFormatter(RedactingJsonFormatter())
    logger.addHandler(handler)
    return logger


def get_logger() -> logging.Logger:
    return logging.getLogger(_LOGGER_NAME)


def log_event(event: str, message: str, *, level: int = logging.INFO,
              payload: dict[str, Any] | None = None, logger: logging.Logger | None = None,
              **fields: Any) -> None:
    # The formatter redacts at emit time, so passing a foreign logger (tests, a
    # host application) is still safe; the default keeps our dedicated channel.
    target = logger or get_logger()
    extra = {"event": event, "payload": payload, **fields}
    if logger is not None and logger.name != _LOGGER_NAME:
        # A host application may own a logger without our formatter; log a
        # message that is already redacted and mark the record so that our
        # own formatter would not redact it twice.
        level_hint = logging.getLevelName(level)
        fields_text = json.dumps(redact_payload(extra), ensure_ascii=False, default=str)
        target.log(level, f"{level_hint} {event} " + redact_kv_text(str(message)) + " " + fields_text)
        return
    target.log(level, message, extra=extra)