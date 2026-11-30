"""Minimal strict deterministic CBOR (RFC 8949 section 4.2.1) for the Appendix A shapes only.

Encoder: definite lengths, shortest heads. Only the value kinds the protocol uses are
supported (unsigned/negative int, bytes, text, list, the empty map, tag 18).

Decoder: there is no generic decoder. ``Reader`` exposes schema-driven primitives that
each expect one specific item kind; every declared length is checked against the bytes
remaining (and the caller's maximum) before any slice is taken. Indefinite lengths,
reserved additional-information values, non-shortest heads, floats/simple values, and
unexpected major types are rejected before anything nested is traversed.
"""
from __future__ import annotations

from typing import Union

from .errors import DecodeError

MT_UINT, MT_NINT, MT_BSTR, MT_TSTR, MT_ARRAY, MT_MAP, MT_TAG, MT_SIMPLE = range(8)


class Tag:
    __slots__ = ("number", "value")

    def __init__(self, number: int, value: object) -> None:
        self.number = number
        self.value = value


EMPTY_MAP = object()  # sentinel encoded as a0
Value = Union[int, bytes, str, list, Tag, object]


def _head(major: int, arg: int) -> bytes:
    if arg < 0:
        raise ValueError("negative head argument")
    if arg < 24:
        return bytes([(major << 5) | arg])
    if arg <= 0xFF:
        return bytes([(major << 5) | 24, arg])
    if arg <= 0xFFFF:
        return bytes([(major << 5) | 25]) + arg.to_bytes(2, "big")
    if arg <= 0xFFFFFFFF:
        return bytes([(major << 5) | 26]) + arg.to_bytes(4, "big")
    if arg <= 0xFFFFFFFFFFFFFFFF:
        return bytes([(major << 5) | 27]) + arg.to_bytes(8, "big")
    raise ValueError("integer out of CBOR range")


def encode(value: Value) -> bytes:
    out = bytearray()
    _enc(value, out)
    return bytes(out)


def _enc(v: Value, out: bytearray) -> None:
    if isinstance(v, bool):
        raise TypeError("bool not supported")
    if isinstance(v, int):
        if v >= 0:
            out += _head(MT_UINT, v)
        else:
            out += _head(MT_NINT, -1 - v)
    elif isinstance(v, (bytes, bytearray, memoryview)):
        b = bytes(v)
        out += _head(MT_BSTR, len(b))
        out += b
    elif isinstance(v, str):
        b = v.encode("utf-8")
        out += _head(MT_TSTR, len(b))
        out += b
    elif isinstance(v, (list, tuple)):
        out += _head(MT_ARRAY, len(v))
        for x in v:
            _enc(x, out)
    elif v is EMPTY_MAP:
        out += _head(MT_MAP, 0)
    elif isinstance(v, dict):
        # deterministic ordering: bytewise lexicographic order of encoded keys
        items = sorted((encode(k), encode(x)) for k, x in v.items())
        if len({k for k, _ in items}) != len(items):
            raise ValueError("duplicate map key")
        out += _head(MT_MAP, len(items))
        for k, x in items:
            out += k
            out += x
    elif isinstance(v, Tag):
        out += _head(MT_TAG, v.number)
        _enc(v.value, out)
    else:
        raise TypeError("unsupported CBOR value type")


class Reader:
    """Strict cursor over an immutable buffer slice."""

    __slots__ = ("_b", "_pos", "_end")

    def __init__(self, data: bytes, start: int = 0, end: int | None = None) -> None:
        if not isinstance(data, bytes):
            raise DecodeError("input must be bytes")
        self._b = data
        self._pos = start
        self._end = len(data) if end is None else end

    @property
    def remaining(self) -> int:
        return self._end - self._pos

    def _take(self, n: int) -> bytes:
        if n < 0 or n > self.remaining:
            raise DecodeError("truncated input")
        s = self._b[self._pos : self._pos + n]
        self._pos += n
        return s

    def _read_head(self) -> tuple[int, int]:
        ib = self._take(1)[0]
        major, ai = ib >> 5, ib & 0x1F
        if major == MT_SIMPLE:
            raise DecodeError("floating-point or simple values are not allowed")
        if ai < 24:
            return major, ai
        if ai == 24:
            arg = self._take(1)[0]
            if arg < 24:
                raise DecodeError("noncanonical integer/length encoding")
        elif ai == 25:
            arg = int.from_bytes(self._take(2), "big")
            if arg <= 0xFF:
                raise DecodeError("noncanonical integer/length encoding")
        elif ai == 26:
            arg = int.from_bytes(self._take(4), "big")
            if arg <= 0xFFFF:
                raise DecodeError("noncanonical integer/length encoding")
        elif ai == 27:
            arg = int.from_bytes(self._take(8), "big")
            if arg <= 0xFFFFFFFF:
                raise DecodeError("noncanonical integer/length encoding")
        elif ai == 31:
            raise DecodeError("indefinite-length items are not allowed")
        else:
            raise DecodeError("reserved additional information")
        return major, arg

    def _expect(self, major: int) -> int:
        m, arg = self._read_head()
        if m != major:
            raise DecodeError("unexpected CBOR item type")
        return arg

    def peek_major(self) -> int:
        if self.remaining < 1:
            raise DecodeError("truncated input")
        return self._b[self._pos] >> 5

    # --- schema primitives ---------------------------------------------------
    def array(self, n: int) -> None:
        if self._expect(MT_ARRAY) != n:
            raise DecodeError("array has wrong length")

    def array_len(self, allowed: tuple[int, ...]) -> int:
        n = self._expect(MT_ARRAY)
        if n not in allowed:
            raise DecodeError("array has wrong length")
        return n

    def array_count(self) -> int:
        """Read an array header and return its declared element count (not traversed)."""
        return self._expect(MT_ARRAY)

    def peek_bstr_len(self) -> int:
        """Return the declared length of the next byte string without consuming it."""
        save = self._pos
        try:
            return self._expect(MT_BSTR)
        finally:
            self._pos = save

    def empty_map(self) -> None:
        if self._expect(MT_MAP) != 0:
            raise DecodeError("unexpected map entries")

    def tag(self, number: int) -> None:
        if self._expect(MT_TAG) != number:
            raise DecodeError("unexpected tag")

    def uint(self) -> int:
        return self._expect(MT_UINT)

    def bstr(self, *, exact: int | None = None, min_len: int = 0, max_len: int) -> bytes:
        n = self._expect(MT_BSTR)
        if exact is not None and n != exact:
            raise DecodeError("byte string has wrong length")
        if n < min_len or n > max_len:
            raise DecodeError("byte string length out of bounds")
        return self._take(n)

    def bstr_span(self, *, max_len: int) -> tuple[int, int]:
        """Like bstr() but returns (start, end) offsets into the underlying buffer."""
        n = self._expect(MT_BSTR)
        if n > max_len:
            raise DecodeError("byte string length out of bounds")
        start = self._pos
        self._take(n)
        return start, start + n

    def tstr(self, *, max_len: int) -> str:
        n = self._expect(MT_TSTR)
        if n > max_len:
            raise DecodeError("text string too long")
        raw = self._take(n)
        try:
            return raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise DecodeError("invalid UTF-8") from None

    def literal(self, text: str) -> None:
        """Expect exactly the text string ``text``."""
        want = text.encode("ascii")
        got = self.tstr(max_len=len(want))
        if got.encode("utf-8") != want:
            raise DecodeError("unexpected literal")

    def done(self) -> None:
        if self._pos != self._end:
            raise DecodeError("trailing bytes")
