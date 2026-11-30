"""Canonical encoding, strict decoding, Base64URL text, limits and fuzzing."""
import base64

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from arqs_e2ee import cbor, wire
from arqs_e2ee.cbor import EMPTY_MAP, Reader, Tag
from arqs_e2ee.errors import Category, DecodeError, E2EEError
from arqs_e2ee.text import decode_artifact, encode_artifact

# --- framing examples table (IMPLEMENTATION_PLAN.md) -------------------------------


@pytest.mark.parametrize("value,hexv", [
    ({1: -19}, "a10132"),
    (bytes.fromhex("a10132"), "43a10132"),
    (b"", "40"),
    (EMPTY_MAP, "a0"),
])
def test_framing_examples(value, hexv):
    assert cbor.encode(value).hex() == hexv


def test_framing_tag18_and_sig_structure():
    assert cbor.encode(Tag(18, [0, 0, 0, 0])).hex().startswith("d284")
    assert wire.sig_structure(b"\x00").hex() == "846a5369676e61747572653143a10132404100"
    assert wire.PROTECTED == cbor.encode({1: -19})


@pytest.mark.parametrize("n", [0, 23, 24, 255, 256, 65535, 65536, 2**32 - 1, 2**32, 2**64 - 1])
def test_shortest_uint_roundtrip(n):
    b = cbor.encode(n)
    r = Reader(b)
    assert r.uint() == n
    r.done()
    assert len(b) == {True: 1}.get(n < 24, 2 if n < 256 else 3 if n < 65536 else 5 if n < 2**32 else 9)


@pytest.mark.parametrize("bad", [
    "1817",                # 23 in 1-byte form
    "190017",              # 2-byte form for small value
    "1a000000ff",          # 4-byte form for 255
    "1b00000000ffffffff",  # 8-byte form for 2^32-1
    "1c", "1d", "1e",      # reserved additional information
    "1f",                  # indefinite (invalid for ints)
])
def test_noncanonical_and_reserved_heads_rejected(bad):
    with pytest.raises(DecodeError):
        Reader(bytes.fromhex(bad)).uint()


@pytest.mark.parametrize("bad", ["f4", "f5", "f6", "f7", "f93c00", "fa3f800000", "fb3ff0000000000000", "ff"])
def test_floats_and_simple_rejected(bad):
    with pytest.raises(DecodeError):
        Reader(bytes.fromhex(bad)).uint()


def test_declared_length_checked_before_allocation():
    # bstr claiming 2^64-1 bytes in a 9-byte buffer: rejected without allocating
    r = Reader(bytes.fromhex("5bffffffffffffffff"))
    with pytest.raises(DecodeError):
        r.bstr(max_len=2**64)
    with pytest.raises(DecodeError):
        Reader(bytes.fromhex("5bffffffffffffffff")).bstr(max_len=100)
    with pytest.raises(DecodeError):
        Reader(bytes.fromhex("9bffffffffffffffff")).array(3)


@pytest.mark.parametrize("raw", [b"\x62\xc0\x80", b"\x63\xed\xa0\x80", b"\x61\xff", b"\x62\xc3"])
def test_invalid_utf8_rejected(raw):
    with pytest.raises(DecodeError):
        Reader(raw).tstr(max_len=10)


def test_indefinite_rejected():
    for b in ("5f4100ff", "7f6161ff", "9f01ff", "bf0101ff"):
        with pytest.raises(DecodeError):
            r = Reader(bytes.fromhex(b))
            r.bstr(max_len=10) if b[0] == "5" else r.array(1)


def test_trailing_and_truncated():
    with pytest.raises(DecodeError):
        r = Reader(b"\x01\x00")
        r.uint()
        r.done()
    with pytest.raises(DecodeError):
        Reader(b"\x43\x01").bstr(max_len=10)


def test_unprotected_map_must_be_empty_and_no_duplicate_key_path():
    # Any non-empty map (including duplicate keys) is rejected before its entries are read.
    with pytest.raises(DecodeError):
        Reader(bytes.fromhex("a201010101")).empty_map()


# --- Base64URL artifact text ---------------------------------------------------------

def test_text_roundtrip_and_strictness():
    data = bytes(range(250))
    t = encode_artifact(data)
    assert t.startswith("e2ee1:") and "=" not in t
    assert decode_artifact(t) == data
    assert decode_artifact(" \t\r\n" + t + "\r\n") == data
    body = t[6:]
    for bad in ["e2ee1:", "E2EE1:" + body, "e2ee2:" + body, t + "=", t[:10] + "\n" + t[10:], body,
                "e2ee1:" + base64.b64encode(data).decode().rstrip("="), t + "A" * ((1 - len(body)) % 4 or 4), t + "é", " " + t]:
        with pytest.raises(E2EEError) as ei:
            decode_artifact(bad)
        assert ei.value.category == Category.INVALID_ARTIFACT


def test_text_noncanonical_unused_bits():
    data = b"\x00"  # encodes to "AA"; "AB" differs only in unused bits
    assert encode_artifact(data) == "e2ee1:AA"
    with pytest.raises(E2EEError):
        decode_artifact("e2ee1:AB")


def test_text_size_limits():
    big = bytes(4096)
    t = encode_artifact(big)
    assert len(t) == 5468
    assert decode_artifact(t) == big
    assert decode_artifact(" " * 256 + t) == big
    with pytest.raises(E2EEError):
        decode_artifact(" " * 257 + t)  # 5725 raw bytes
    with pytest.raises(E2EEError):
        encode_artifact(bytes(4097))
    with pytest.raises(E2EEError):
        decode_artifact("e2ee1:" + "A" * 5464)  # > 5468 text
    with pytest.raises(E2EEError):
        decode_artifact("e2ee1:" + "A" * 10_000_000)  # bounded before decoding


# --- fuzzing ---------------------------------------------------------------------------

PARSERS = [
    lambda b: wire.parse_envelope(b, max_envelope=4096),
    lambda b: wire.parse_pairing_artifact(b),
    lambda b: wire.parse_signed_message(b, max_payload=2048, max_signed=4096),
]


@settings(max_examples=3000, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.binary(max_size=600))
def test_fuzz_random_bytes_only_structured_errors(data):
    for p in PARSERS:
        try:
            p(data)
        except E2EEError:
            pass


def _sample_objects():
    from arqs_e2ee import crypto
    k = crypto.SigningKey(bytes(range(32)))
    x = crypto.KemPrivateKey(bytes(range(1, 33)))
    ident = wire.Identity(x.public, k.public)
    inv = wire.sign1(wire.invitation_payload(b"\x11" * 32, "org.ex", ident), k)
    msg = wire.sign1(wire.message_payload("org.ex", b"\x01" * 32, b"\x02" * 32, b"\x03" * 32, b"\x04" * 16, b"pay"), k)
    env = wire.encode_envelope(b"\x05" * 32, bytes(80))
    return inv, msg, env


INV, MSG, ENV = _sample_objects()


@settings(max_examples=3000, deadline=None)
@given(st.sampled_from([0, 1, 2]), st.integers(min_value=0, max_value=10_000), st.integers(min_value=0, max_value=255),
       st.sampled_from(["flip", "insert", "delete", "truncate"]))
def test_fuzz_mutations_never_accept_noncanonical(which, pos, val, op):
    base = [INV, MSG, ENV][which]
    b = bytearray(base)
    i = pos % len(b)
    if op == "flip":
        b[i] ^= (val or 1)
    elif op == "insert":
        b.insert(i, val)
    elif op == "delete":
        del b[i]
    else:
        del b[i:]
    data = bytes(b)
    try:
        if which == 0:
            obj = wire.parse_pairing_artifact(data)
            # accepted only if bytes are unchanged (signature covers everything else)
            assert data == base and obj.signed_bytes == base
        elif which == 1:
            m = wire.parse_signed_message(data, max_payload=2048, max_signed=4096)
            # deterministic re-encoding check: accepted input is canonical
            re = wire.encode_sign1(wire.message_payload(m.context, m.relationship_id, m.sender_identity_id,
                                                        m.recipient_identity_id, m.message_id,
                                                        m.application_payload), m.signature)
            assert re == data
        else:
            e = wire.parse_envelope(data, max_envelope=4096)
            assert wire.encode_envelope(e.recipient_identity_id, e.enc_ct) == data
    except E2EEError:
        pass


@settings(max_examples=500, deadline=None)
@given(st.binary(max_size=2048), st.from_regex(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", fullmatch=True),
       st.binary(min_size=16, max_size=16))
def test_message_roundtrip_property(payload, ctx, mid):
    from arqs_e2ee import crypto
    k = crypto.SigningKey(bytes(32))
    signed = wire.sign1(wire.message_payload(ctx, b"\x01" * 32, b"\x02" * 32, b"\x03" * 32, mid, payload), k)
    m = wire.parse_signed_message(signed, max_payload=2048, max_signed=4096)
    assert (m.context, m.message_id, m.application_payload) == (ctx, mid, payload)
    wire.verify_sign1(m.payload_bytes, m.signature, k.public)


def test_context_validation():
    for good in ["a", "A" * 128, "org.example.app", "0-_."]:
        assert wire.validate_context(good) == good
    for bad in ["", "A" * 129, "-a", ".a", "a b", "a\n", "é", "a/b", "a\x00"]:
        with pytest.raises(E2EEError):
            wire.validate_context(bad)


@settings(max_examples=2000, deadline=None)
@given(st.text(max_size=300) | st.binary(max_size=300).map(lambda b: "e2ee1:" + base64.urlsafe_b64encode(b).decode()))
def test_fuzz_artifact_text(text):
    try:
        out = decode_artifact(text)
        assert encode_artifact(out) == text.strip(" \t\r\n")
    except E2EEError:
        pass
