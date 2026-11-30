"""Portable artifact text: ``e2ee1:`` + unpadded canonical Base64URL (sections 4.3, 10)."""
from __future__ import annotations

import base64

from .errors import Category, DecodeError
from .limits import MAX_ARTIFACT_BYTES, MAX_ARTIFACT_RAW_INPUT, MAX_ARTIFACT_TEXT, MAX_EXTERIOR_WHITESPACE

PREFIX = "e2ee1:"
_ALPHABET = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
_WS = b" \t\r\n"


def encode_artifact(signed: bytes) -> str:
    if not isinstance(signed, bytes) or not 0 < len(signed) <= MAX_ARTIFACT_BYTES:
        raise DecodeError("artifact size out of bounds", Category.INVALID_ARTIFACT)
    return PREFIX + base64.urlsafe_b64encode(signed).rstrip(b"=").decode("ascii")


def decode_artifact(text: str | bytes) -> bytes:
    err = Category.INVALID_ARTIFACT
    if isinstance(text, str):
        if len(text) > MAX_ARTIFACT_RAW_INPUT:  # bound before any further work
            raise DecodeError("artifact text too long", err)
        try:
            raw = text.encode("ascii")
        except UnicodeEncodeError:
            raise DecodeError("artifact text is not ASCII", err) from None
    elif isinstance(text, (bytes, bytearray)):
        raw = bytes(text)
    else:
        raise DecodeError("artifact text must be str or bytes", err)
    if len(raw) > MAX_ARTIFACT_RAW_INPUT:
        raise DecodeError("artifact text too long", err)
    stripped = raw.strip(_WS)
    if len(raw) - len(stripped) > MAX_EXTERIOR_WHITESPACE:
        raise DecodeError("too much exterior whitespace", err)
    if len(stripped) > MAX_ARTIFACT_TEXT:
        raise DecodeError("artifact text too long", err)
    if not stripped.startswith(PREFIX.encode()):
        raise DecodeError("missing e2ee1: prefix", err)
    body = stripped[len(PREFIX):]
    if not body or any(c not in _ALPHABET for c in body):
        raise DecodeError("invalid Base64URL character", err)
    if len(body) % 4 == 1:
        raise DecodeError("invalid Base64URL length", err)
    padded = body + b"=" * (-len(body) % 4)
    try:
        out = base64.b64decode(padded, altchars=b"-_", validate=True)
    except (ValueError, TypeError):
        raise DecodeError("invalid Base64URL", err) from None
    if base64.urlsafe_b64encode(out).rstrip(b"=") != body:
        raise DecodeError("noncanonical Base64URL", err)
    if not 0 < len(out) <= MAX_ARTIFACT_BYTES:
        raise DecodeError("artifact size out of bounds", err)
    return out
