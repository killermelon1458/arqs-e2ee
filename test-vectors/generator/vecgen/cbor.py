"""Minimal deterministic CBOR encoder (RFC 8949 s4.2.1) - TEST TOOLING ONLY.

Supports exactly what the ARQS E2EE V1 fixtures need: unsigned/negative
integers, byte strings, text strings, arrays, maps (core deterministic key
ordering: bytewise lexicographic order of the encoded keys) and tags.

To build deliberately *noncanonical* negative artifacts, the module also
offers `Raw` (pre-encoded bytes spliced in verbatim) and helpers that emit
non-shortest heads or indefinite-length items. None of those helpers is used
for valid fixtures.
"""

from __future__ import annotations

import struct


class Raw:
    """Pre-encoded CBOR bytes, inserted verbatim (used for negative cases)."""

    __slots__ = ("data",)

    def __init__(self, data: bytes):
        self.data = bytes(data)


class Tag:
    __slots__ = ("tag", "value")

    def __init__(self, tag: int, value):
        self.tag = tag
        self.value = value


def head(major: int, arg: int) -> bytes:
    """Shortest-form head for major type 0..7 and argument arg."""
    if arg < 0:
        raise ValueError("negative argument")
    mt = major << 5
    if arg < 24:
        return bytes([mt | arg])
    if arg < 0x100:
        return bytes([mt | 24, arg])
    if arg < 0x10000:
        return bytes([mt | 25]) + struct.pack(">H", arg)
    if arg < 0x100000000:
        return bytes([mt | 26]) + struct.pack(">I", arg)
    if arg < 0x10000000000000000:
        return bytes([mt | 27]) + struct.pack(">Q", arg)
    raise ValueError("argument too large for CBOR head")


def head_width(major: int, arg: int, ai: int) -> bytes:
    """Head with an explicit additional-info width (24..27); may be NON-shortest."""
    mt = major << 5
    if ai == 24:
        return bytes([mt | 24, arg])
    if ai == 25:
        return bytes([mt | 25]) + struct.pack(">H", arg)
    if ai == 26:
        return bytes([mt | 26]) + struct.pack(">I", arg)
    if ai == 27:
        return bytes([mt | 27]) + struct.pack(">Q", arg)
    raise ValueError("ai must be 24..27")


def enc(value) -> bytes:
    """Deterministic encoding. bool/None/float deliberately unsupported."""
    if isinstance(value, Raw):
        return value.data
    if isinstance(value, bool) or value is None or isinstance(value, float):
        raise TypeError("type not used by ARQS E2EE V1 fixtures: %r" % (value,))
    if isinstance(value, int):
        if value >= 0:
            return head(0, value)
        return head(1, -1 - value)
    if isinstance(value, (bytes, bytearray)):
        return head(2, len(value)) + bytes(value)
    if isinstance(value, str):
        b = value.encode("utf-8")
        return head(3, len(b)) + b
    if isinstance(value, (list, tuple)):
        return head(4, len(value)) + b"".join(enc(v) for v in value)
    if isinstance(value, dict):
        items = [(enc(k), enc(v)) for k, v in value.items()]
        items.sort(key=lambda kv: kv[0])
        for i in range(1, len(items)):
            if items[i][0] == items[i - 1][0]:
                raise ValueError("duplicate map key")
        return head(5, len(items)) + b"".join(k + v for k, v in items)
    if isinstance(value, Tag):
        return head(6, value.tag) + enc(value.value)
    raise TypeError("unsupported type %r" % type(value))


# ---- helpers for negative (noncanonical) constructions ----------------------

def array_raw(items_encoded: list[bytes], head_bytes: bytes | None = None) -> bytes:
    h = head(4, len(items_encoded)) if head_bytes is None else head_bytes
    return h + b"".join(items_encoded)


def indefinite_array(items_encoded: list[bytes]) -> bytes:
    return b"\x9f" + b"".join(items_encoded) + b"\xff"


def indefinite_bstr(chunks: list[bytes]) -> bytes:
    return b"\x5f" + b"".join(head(2, len(c)) + c for c in chunks) + b"\xff"


def indefinite_tstr(chunks: list[bytes]) -> bytes:
    return b"\x7f" + b"".join(head(3, len(c)) + c for c in chunks) + b"\xff"


def bstr_raw(data: bytes, ai: int | None = None) -> bytes:
    """Byte string with optional forced (non-shortest) length width."""
    if ai is None:
        return head(2, len(data)) + data
    return head_width(2, len(data), ai) + data


def tstr_bytes(data: bytes) -> bytes:
    """Text string head over arbitrary (possibly invalid UTF-8) bytes."""
    return head(3, len(data)) + data


def float16_one() -> bytes:
    return b"\xf9\x3c\x00"  # 1.0 as half float
