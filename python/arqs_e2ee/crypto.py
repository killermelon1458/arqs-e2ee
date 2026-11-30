"""Provider adapter for the fixed hpke-ed25519.v1 suite.

Providers (see docs/feasibility/python.md):
* HPKE Base DHKEM(X25519,HKDF-SHA256)/HKDF-SHA256/AES-256-GCM, X25519 keys: pyca/cryptography.
* Ed25519 (pure, RFC 8032): PyNaCl / libsodium (verification; point decoding for
  identity import via ``crypto_core_ed25519_add``, which decodes and checks curve
  membership without a prime-order-subgroup restriction).
* SHA-256: hashlib.  CSPRNG: os.urandom.

This module performs no curve arithmetic. It adds the exact byte/integer predicates of
PROTOCOL_V1.md section 5.1 (canonical range checks and fixed canonical low-/small-order
encoding lists) in front of the providers, which never see noncanonical input.
"""
from __future__ import annotations

import hashlib
import os

import nacl.bindings
import nacl.exceptions
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import x25519

from .errors import Category, E2EEError

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493

X25519_LOW_ORDER = frozenset(
    {
        (0).to_bytes(32, "little"),
        (1).to_bytes(32, "little"),
        (P - 1).to_bytes(32, "little"),
        bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
    }
)

ED25519_SMALL_ORDER = frozenset(
    bytes.fromhex(h)
    for h in (
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    )
)
ED25519_X0_SIGN1 = frozenset(
    {
        bytes.fromhex("0100000000000000000000000000000000000000000000000000000000000080"),
        bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    }
)

_SUITE = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
ENC_LEN = 32
TAG_LEN = 16


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def random_bytes(n: int) -> bytes:
    return os.urandom(n)


# --- key predicates ----------------------------------------------------------------

def x25519_public_ok(u: bytes) -> bool:
    """Section 5.1 X25519 predicate for a public value or HPKE ``enc``."""
    if not isinstance(u, bytes) or len(u) != 32:
        return False
    if u[31] & 0x80:
        return False
    if int.from_bytes(u, "little") >= P:
        return False
    return u not in X25519_LOW_ORDER


def ed25519_point_ok(b: bytes) -> bool:
    """Non-arithmetic part of the section 5.1 point predicate (canonical y, sign, small order).

    Decodability (x exists) and the cofactorless equation are established by libsodium
    during signature verification.
    """
    if not isinstance(b, bytes) or len(b) != 32:
        return False
    if int.from_bytes(b, "little") & ((1 << 255) - 1) >= P:
        return False
    if b in ED25519_X0_SIGN1:
        return False
    return b not in ED25519_SMALL_ORDER


if not nacl.bindings.has_crypto_core_ed25519:  # minimal libsodium builds lack point decoding
    raise ImportError("libsodium build without crypto_core_ed25519 cannot enforce section 5.1")

_ED25519_BASE = bytes.fromhex("5866666666666666666666666666666666666666666666666666666666666666")


def ed25519_decodes(b: bytes) -> bool:
    """Provider check that ``b`` decodes to a point on the curve (an x exists, section 5.1).

    libsodium's ``crypto_core_ed25519_add`` decodes both operands with ``ge25519_frombytes``
    and rejects points not on the curve; unlike ``crypto_core_ed25519_is_valid_point`` and
    ``crypto_sign_ed25519_pk_to_curve25519`` it does not reject mixed-order points
    (PY-F04), so it matches the section 5.1 predicate when combined with the byte checks.
    """
    try:
        nacl.bindings.crypto_core_ed25519_add(b, _ED25519_BASE)
    except (nacl.exceptions.RuntimeError, nacl.exceptions.ValueError, nacl.exceptions.TypeError, ValueError,
            TypeError):
        return False
    return True


def ed25519_public_ok(a: bytes) -> bool:
    """Complete section 5.1 predicate for an Ed25519 public key A (identity import)."""
    return ed25519_point_ok(a) and ed25519_decodes(a)


def ed25519_signature_encoding_ok(signature: bytes) -> bool:
    """Key-independent signature checks (Rev 3 pre-deferral rule): 64 bytes, S < L,
    R canonical (y < p, no sign bit with x = 0) and R not one of the small-order encodings.
    Whether R decodes to a curve point is deliberately NOT checked here (Rev 3 draft
    section 8.2.1 / SPEC-18): such input is deferred and rejected by the full rerun."""
    if not isinstance(signature, bytes) or len(signature) != 64:
        return False
    if int.from_bytes(signature[32:], "little") >= L:
        return False
    return ed25519_point_ok(signature[:32])


def check_x25519_public(u: bytes) -> None:
    if not x25519_public_ok(u):
        raise E2EEError(Category.INVALID_KEY, "X25519 public key rejected")


def check_ed25519_public(a: bytes) -> None:
    if not ed25519_public_ok(a):
        raise E2EEError(Category.INVALID_KEY, "Ed25519 public key rejected")


# --- Ed25519 -----------------------------------------------------------------------

def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    """Strict section 5.1 verification. Returns False on any failure."""
    if not isinstance(signature, bytes) or len(signature) != 64:
        return False
    if not ed25519_point_ok(public) or not ed25519_point_ok(signature[:32]):
        return False
    if int.from_bytes(signature[32:], "little") >= L:
        return False
    try:
        nacl.bindings.crypto_sign_open(signature + message, public)
    except (nacl.exceptions.BadSignatureError, nacl.exceptions.ValueError, ValueError, TypeError):
        return False
    return True


class _Secret:
    """Opaque holder for private key bytes; never rendered."""

    __slots__ = ("_v",)

    def __init__(self, v: bytes) -> None:
        object.__setattr__(self, "_v", bytes(v))

    def __setattr__(self, k, v):  # noqa: ANN001
        raise AttributeError("immutable")

    def __repr__(self) -> str:
        return "<secret redacted>"

    __str__ = __repr__

    def __reduce__(self):  # prevent pickling secrets by accident
        raise TypeError("secret material is not serialisable")


class SigningKey:
    __slots__ = ("_seed", "_sk64", "public")

    def __init__(self, seed: bytes) -> None:
        if not isinstance(seed, bytes) or len(seed) != 32:
            raise E2EEError(Category.STATE_CORRUPT, "invalid Ed25519 seed")
        pk, sk64 = nacl.bindings.crypto_sign_seed_keypair(seed)
        object.__setattr__(self, "_seed", _Secret(seed))
        object.__setattr__(self, "_sk64", _Secret(sk64))
        object.__setattr__(self, "public", bytes(pk))

    def __setattr__(self, k, v):  # noqa: ANN001
        raise AttributeError("immutable")

    @classmethod
    def generate(cls) -> "SigningKey":
        while True:
            k = cls(random_bytes(32))
            if ed25519_point_ok(k.public):  # always true for honest keygen; defensive
                return k

    def sign(self, message: bytes) -> bytes:
        return nacl.bindings.crypto_sign(message, self._sk64._v)[:64]

    def seed_bytes(self) -> bytes:
        """Raw seed for the storage layer only."""
        return self._seed._v

    def __repr__(self) -> str:
        return "SigningKey(<redacted>)"


class KemPrivateKey:
    __slots__ = ("_k", "public")

    def __init__(self, raw: bytes) -> None:
        if not isinstance(raw, bytes) or len(raw) != 32:
            raise E2EEError(Category.STATE_CORRUPT, "invalid X25519 private key")
        k = x25519.X25519PrivateKey.from_private_bytes(raw)
        object.__setattr__(self, "_k", k)
        object.__setattr__(self, "public", k.public_key().public_bytes_raw())

    def __setattr__(self, k, v):  # noqa: ANN001
        raise AttributeError("immutable")

    @classmethod
    def generate(cls) -> "KemPrivateKey":
        while True:
            k = cls(x25519.X25519PrivateKey.generate().private_bytes_raw())
            if x25519_public_ok(k.public):
                return k

    def raw_bytes(self) -> bytes:
        """Raw private scalar for the storage layer only."""
        return self._k.private_bytes_raw()

    def __repr__(self) -> str:
        return "KemPrivateKey(<redacted>)"


# --- HPKE --------------------------------------------------------------------------

def hpke_seal(recipient_public: bytes, info: bytes, plaintext: bytes) -> bytes:
    """Single-shot Base-mode seal, empty AAD, seq 0. Returns enc(32) || ct."""
    check_x25519_public(recipient_public)
    pub = x25519.X25519PublicKey.from_public_bytes(recipient_public)
    try:
        out = _SUITE.encrypt(plaintext, pub, info=info)
    except ValueError:
        raise E2EEError(Category.INVALID_KEY, "HPKE encapsulation failed") from None
    if len(out) != ENC_LEN + len(plaintext) + TAG_LEN:
        raise E2EEError(Category.DECRYPTION_FAILED, "unexpected provider output length")
    return out


def hpke_open(private: KemPrivateKey, info: bytes, enc_ct: bytes) -> bytes:
    if len(enc_ct) < ENC_LEN + TAG_LEN:
        raise E2EEError(Category.DECRYPTION_FAILED, "ciphertext too short")
    if not x25519_public_ok(enc_ct[:ENC_LEN]):
        raise E2EEError(Category.INVALID_KEY, "HPKE encapsulation rejected")
    try:
        return _SUITE.decrypt(enc_ct, private._k, info=info)
    except (InvalidTag, ValueError):
        raise E2EEError(Category.DECRYPTION_FAILED, "HPKE open failed") from None
