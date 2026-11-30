"""Wire objects of PROTOCOL_V1.md sections 4-8 and Appendices A/B.

Every parser here is schema-driven over ``cbor.Reader`` and consumes its input exactly.
Signatures are verified over the exact received payload bytes.
"""
from __future__ import annotations

import dataclasses
import re

from . import cbor, crypto
from .cbor import EMPTY_MAP, Reader, Tag
from .errors import Category, DecodeError, E2EEError
from .limits import MAX_ARTIFACT_BYTES

PROFILE = "hpke-ed25519.v1"
PROTECTED = bytes.fromhex("a10132")  # C({1: -19})
COSE_SIGN1_TAG = 18
SIG_LEN = 64
D_IDENTITY = "arqs-e2ee.identity"
D_INVITATION = "arqs-e2ee.invitation"
D_RESPONSE = "arqs-e2ee.response"
D_RELATIONSHIP = "arqs-e2ee.relationship"
D_MESSAGE = "arqs-e2ee.message"
D_HPKE = "arqs-e2ee.hpke"
D_SIGNATURE1 = "Signature1"
MAX_CONTEXT = 128
_CONTEXT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", re.ASCII)
MIN_ENC_CT = crypto.ENC_LEN + crypto.TAG_LEN


def validate_context(ctx: object) -> str:
    if not isinstance(ctx, str) or len(ctx) > MAX_CONTEXT or not _CONTEXT_RE.fullmatch(ctx):
        raise E2EEError(Category.INVALID_ARGUMENT, "invalid application context")
    return ctx


def _remap(e: DecodeError, cat: Category) -> DecodeError:
    if e.category == Category.INVALID_ENCODING:
        return DecodeError(e.detail, cat)
    return e


# --- identity ------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class Identity:
    x25519_public: bytes
    ed25519_public: bytes

    def value(self) -> list:
        return [1, self.x25519_public, self.ed25519_public]

    @property
    def identity_id(self) -> bytes:
        return identity_id(self)

    def validate(self) -> None:
        crypto.check_x25519_public(self.x25519_public)
        crypto.check_ed25519_public(self.ed25519_public)


def identity_id(ident: Identity) -> bytes:
    return crypto.sha256(cbor.encode([D_IDENTITY, 1, ident.value()]))


def _read_identity(r: Reader) -> Identity:
    r.array(3)
    if r.uint() != 1:
        raise DecodeError("unsupported identity version", Category.UNSUPPORTED_VERSION)
    x = r.bstr(exact=32, max_len=32)
    e = r.bstr(exact=32, max_len=32)
    ident = Identity(x, e)
    ident.validate()
    return ident


def _read_context(r: Reader) -> str:
    ctx = r.tstr(max_len=MAX_CONTEXT)
    if not _CONTEXT_RE.fullmatch(ctx):
        raise DecodeError("invalid application context")
    return ctx


def _read_profile(r: Reader) -> None:
    p = r.tstr(max_len=64)
    if p != PROFILE:
        raise DecodeError("unsupported profile", Category.UNSUPPORTED_PROFILE)


# --- COSE_Sign1 ----------------------------------------------------------------------

def sig_structure(payload: bytes) -> bytes:
    return cbor.encode([D_SIGNATURE1, PROTECTED, b"", payload])


def encode_sign1(payload: bytes, signature: bytes) -> bytes:
    if len(signature) != SIG_LEN:
        raise ValueError("bad signature length")
    return cbor.encode(Tag(COSE_SIGN1_TAG, [PROTECTED, EMPTY_MAP, payload, signature]))


def sign1(payload: bytes, key: crypto.SigningKey) -> bytes:
    return encode_sign1(payload, key.sign(sig_structure(payload)))


def parse_sign1(data: bytes, *, max_payload: int) -> tuple[bytes, bytes]:
    """Returns (exact payload bytes, signature). Structure only; no verification."""
    r = Reader(data)
    r.tag(COSE_SIGN1_TAG)
    r.array(4)
    prot = r.bstr(max_len=16)
    if prot != PROTECTED:
        raise DecodeError("unsupported COSE protected header")
    r.empty_map()
    payload = r.bstr(max_len=max_payload)
    sig = r.bstr(exact=SIG_LEN, max_len=SIG_LEN)
    r.done()
    return payload, sig


def verify_sign1(payload: bytes, sig: bytes, ed25519_public: bytes) -> None:
    if not crypto.ed25519_verify(ed25519_public, sig_structure(payload), sig):
        raise E2EEError(Category.INVALID_SIGNATURE, "signature verification failed")


# --- pairing artifacts ---------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class Invitation:
    signed_bytes: bytes
    payload: bytes
    invitation_id: bytes
    context: str
    identity: Identity

    @property
    def invitation_hash(self) -> bytes:
        return crypto.sha256(self.signed_bytes)


@dataclasses.dataclass(frozen=True)
class Response:
    signed_bytes: bytes
    payload: bytes
    invitation_id: bytes
    invitation_hash: bytes
    context: str
    identity: Identity

    @property
    def response_hash(self) -> bytes:
        return crypto.sha256(self.signed_bytes)


def invitation_payload(invitation_id: bytes, context: str, ident: Identity) -> bytes:
    return cbor.encode([D_INVITATION, 1, invitation_id, context, ident.value(), [PROFILE]])


def response_payload(invitation_id: bytes, invitation_hash: bytes, context: str, ident: Identity) -> bytes:
    return cbor.encode([D_RESPONSE, 1, invitation_id, invitation_hash, context, ident.value(), PROFILE])


def parse_pairing_artifact(signed: bytes) -> Invitation | Response:
    """Strict parse + self-signature verification of an invitation or response."""
    if not isinstance(signed, bytes) or len(signed) > MAX_ARTIFACT_BYTES:
        raise DecodeError("artifact too large", Category.INVALID_ARTIFACT)
    try:
        payload, sig = parse_sign1(signed, max_payload=MAX_ARTIFACT_BYTES)
        r = Reader(payload)
        n = r.array_len((6, 7))
        domain = r.tstr(max_len=32)
        if n == 6 and domain == D_INVITATION:
            if r.uint() != 1:
                raise DecodeError("unsupported invitation version", Category.UNSUPPORTED_VERSION)
            inv_id = r.bstr(exact=32, max_len=32)
            ctx = _read_context(r)
            ident = _read_identity(r)
            # supported_profiles: exactly one element in V1
            if r.array_count() != 1:
                raise DecodeError("unsupported profile list", Category.UNSUPPORTED_PROFILE)
            _read_profile(r)
            r.done()
            obj: Invitation | Response = Invitation(signed, payload, inv_id, ctx, ident)
        elif n == 7 and domain == D_RESPONSE:
            if r.uint() != 1:
                raise DecodeError("unsupported response version", Category.UNSUPPORTED_VERSION)
            inv_id = r.bstr(exact=32, max_len=32)
            inv_hash = r.bstr(exact=32, max_len=32)
            ctx = _read_context(r)
            ident = _read_identity(r)
            _read_profile(r)
            r.done()
            obj = Response(signed, payload, inv_id, inv_hash, ctx, ident)
        else:
            raise DecodeError("unknown artifact type")
    except DecodeError as e:
        raise _remap(e, Category.INVALID_ARTIFACT) from None
    verify_sign1(payload, sig, obj.identity.ed25519_public)
    return obj


def relationship_id(invitation_signed: bytes, response_signed: bytes) -> bytes:
    return crypto.sha256(
        cbor.encode([D_RELATIONSHIP, 1, crypto.sha256(invitation_signed), crypto.sha256(response_signed)])
    )


# --- inner message -----------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class InnerMessage:
    """Parsed but UNVERIFIED inner message. Byte fields carrying (unverified) plaintext are
    excluded from ``repr`` so logging the object cannot leak it (PYR-F7)."""

    signed_bytes: bytes = dataclasses.field(repr=False)
    payload_bytes: bytes = dataclasses.field(repr=False)  # canonical_inner_message_bytes
    signature: bytes = dataclasses.field(repr=False)
    context: str
    relationship_id: bytes
    sender_identity_id: bytes
    recipient_identity_id: bytes
    message_id: bytes
    application_payload: bytes = dataclasses.field(repr=False)


def message_payload(context: str, rel: bytes, sender: bytes, recipient: bytes, mid: bytes, app_payload: bytes) -> bytes:
    return cbor.encode([D_MESSAGE, 1, PROFILE, context, rel, sender, recipient, mid, app_payload])


def parse_signed_message(signed: bytes, *, max_payload: int, max_signed: int) -> InnerMessage:
    """Strict structural parse. Does NOT verify the signature (needs the pinned key)."""
    if len(signed) > max_signed:
        raise E2EEError(Category.PAYLOAD_TOO_LARGE, "signed message too large")
    try:
        payload, sig = parse_sign1(signed, max_payload=max_signed)
        r = Reader(payload)
        r.array(9)
        r.literal(D_MESSAGE)
        if r.uint() != 1:
            raise DecodeError("unsupported message version", Category.UNSUPPORTED_VERSION)
        _read_profile(r)
        ctx = _read_context(r)
        rel = r.bstr(exact=32, max_len=32)
        snd = r.bstr(exact=32, max_len=32)
        rcp = r.bstr(exact=32, max_len=32)
        mid = r.bstr(exact=16, max_len=16)
        # policy size violation is reported distinctly from structural failure
        if r.peek_bstr_len() > max_payload:
            raise E2EEError(Category.PAYLOAD_TOO_LARGE, "application payload too large")
        app = r.bstr(max_len=max_payload)
        r.done()
    except DecodeError as e:
        raise _remap(e, Category.INVALID_ARTIFACT) from None
    return InnerMessage(signed, payload, sig, ctx, rel, snd, rcp, mid, app)


# --- outer envelope ----------------------------------------------------------------

def outer_header(recipient_identity_id: bytes) -> list:
    return [1, PROFILE, recipient_identity_id]


def hpke_info(recipient_identity_id: bytes) -> bytes:
    return cbor.encode([D_HPKE, outer_header(recipient_identity_id)])


def encode_envelope(recipient_identity_id: bytes, enc_ct: bytes) -> bytes:
    return cbor.encode([outer_header(recipient_identity_id), enc_ct])


@dataclasses.dataclass(frozen=True)
class Envelope:
    recipient_identity_id: bytes
    enc_ct: bytes


def parse_envelope(wire: bytes, *, max_envelope: int) -> Envelope:
    if not isinstance(wire, bytes):
        raise E2EEError(Category.INVALID_ARGUMENT, "envelope must be bytes")
    if len(wire) > max_envelope:
        raise E2EEError(Category.PAYLOAD_TOO_LARGE, "envelope too large")
    try:
        r = Reader(wire)
        r.array(2)
        r.array(3)
        if r.uint() != 1:
            raise DecodeError("unsupported envelope version", Category.UNSUPPORTED_VERSION)
        _read_profile(r)
        rcp = r.bstr(exact=32, max_len=32)
        enc_ct = r.bstr(min_len=MIN_ENC_CT, max_len=max_envelope)
        r.done()
    except DecodeError as e:
        raise _remap(e, Category.INVALID_ARTIFACT) from None
    return Envelope(rcp, enc_ct)
