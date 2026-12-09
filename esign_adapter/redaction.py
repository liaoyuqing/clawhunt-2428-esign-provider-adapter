"""Redaction helpers.

Mobile numbers and ID numbers are masked before they can reach a log record,
an exception message or a provider request dump.
"""
from __future__ import annotations

import re

_QUOTED = chr(34)  # double quote, kept out of the regex literals below

# 11-digit mainland mobile numbers, anywhere inside a string.
MOBILE_PATTERN = r"(1[3-9]\d)(\d{4})(\d{4})"
_MOBILE = re.compile(r"(?<![0-9A-Za-z])(?:86[-\s]?)?" + MOBILE_PATTERN + r"(?![0-9])")
# One pass for both ID lengths: the 18-char branch is tried first, so a
# 15-digit match can never start inside an 18-char ID.
ID_ANY_PATTERN = r"(?<![0-9A-Za-z])(?:\d{6}\d{8}[0-9Xx]{4}|\d{6}\d{6}\d{3})(?![0-9A-Za-z])"
_ID_ANY = re.compile(ID_ANY_PATTERN)
# JSON / form style pairs: "mobile": "...", id_number=..., and similar keys.
_KEYS = ("mobile|phone|tel|msisdn|id_number|id_card|idcard|id_no|identity_no|"
         "identity_number|cert_no|certificate_id")
# A value may hold quotes, but never whitespace or a list separator.
_VALUE_CHARS = r"[^\\s,;&)\\]\\"

def _kv_pattern() -> str:
    keys = "(?:" + _KEYS + ")"
    quote = re.escape(_QUOTED)
    quoted_key = quote + "?(" + keys + ")" + quote
    bare_key = "(" + keys + ")[ " + re.escape(chr(9)) + "]+"
    separator = r"\\s*[:=]\\s*"
    value = quote + "?(" + _VALUE_CHARS + ")" + quote
    return r"(?<![A-Za-z0-9_])(?:" + quoted_key + "|" + bare_key + ")" + separator + value

_KV = re.compile(_kv_pattern(), re.IGNORECASE)


def mask_mobile(value: str) -> str:
    """13812345678 -> 138****5678"""
    digits = re.sub(r"[-\s]", "", value)
    if len(digits) < 7:
        return "*" * len(digits)
    return digits[:3] + "****" + digits[-4:]


def mask_id_number(value: str) -> str:
    """110101199003071234 -> 1101**********1234"""
    body = value.strip()
    if len(body) <= 8:
        return "*" * len(body)
    return body[:4] + "*" * (len(body) - 8) + body[-4:]


def _mask_id_match(match: re.Match[str]) -> str:
    value = match.group(0)
    return value[:4] + "*" * (len(value) - 8) + value[-4:]


def redact_text(text: str) -> str:
    """Redact every mobile and ID number inside free text (logs, errors)."""
    if not text:
        return text
    # IDs first: a citizen ID contains an 11-digit run that looks like a mobile.
    out = _ID_ANY.sub(_mask_id_match, text)
    return _MOBILE.sub(lambda m: m.group(1) + "****" + m.group(3), out)


def redact_kv_text(text: str) -> str:
    """Redact labelled values regardless of their shape (JSON, form, logfmt)."""
    if not text:
        return text
    # Two passes: the label-aware pass fixes the value boundary, the plain pass
    # then masks whatever number that value holds.
    labelled = _KV.sub(lambda m: m.group(1) + '\x00', text)
    return _redact_values(text)


def _redact_values(text: str) -> str:
    parts: list[str] = []
    cursor = 0
    for match in _KV.finditer(text):
        parts.append(redact_text(text[cursor:match.start(2)]))
        parts.append(redact_text(match.group(2)))
        cursor = match.end(2)
    parts.append(redact_text(text[cursor:]))
    return ''.join(parts)


def redact_value(key: str, value: object) -> object:
    lower = key.lower()
    if not isinstance(value, str):
        return value
    if lower in {"mobile", "phone", "tel", "msisdn"} or lower.endswith("_mobile"):
        return mask_mobile(value)
    if lower in {"id_number", "id_card", "idcard", "id_no", "identity_no",
                 "identity_number", "cert_no", "certificate_id"}:
        return mask_id_number(value)
    return redact_text(value)


def redact_payload(payload: object) -> object:
    """Recursively redact a dict/list payload before it is logged."""
    if isinstance(payload, dict):
        return {k: redact_payload(redact_value(str(k), v)) for k, v in payload.items()}
    if isinstance(payload, (list, tuple)):
        return [redact_payload(item) for item in payload]
    if isinstance(payload, str):
        return redact_text(payload)
    return payload


def redact_labelled(text: str) -> str:
    """Mask the value that follows a label, however the label is spelled."""
    return redact_kv_text(text)