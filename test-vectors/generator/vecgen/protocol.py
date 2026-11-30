"""ARQS E2EE V1 object builders for the TEST-ONLY generator.

Valid objects are produced with the deterministic encoder in `cbor.py` and
maintained providers (pyca/cryptography for Ed25519/X25519/AES-GCM, pyhpke for
HPKE with an injected, test-only ephemeral key derived via RFC 9180
DeriveKeyPair). `crafted_hpke_seal` is a test-only re-statement of the RFC 9180
Base-mode key schedule used ONLY to build malicious envelopes that a provider
refuses to produce (low-order / noncanonical `enc`); it is verified against the
RFC 9180 companion vector and against pyhpke before use.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct

from cryptography.hazmat.primitives import hashes, hpke as c_hpke
from cryptography.hazmat.primitives.asymmetric import ed25519 as c_ed, x25519 as c_x
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from pyhpke import AEADId, CipherSuite, KDFId, KEMId

from . import cbor
from .cbor import Tag, enc

PROFILE = "hpke-ed25519.v1"
PROTECTED = bytes.fromhex("a10132")
SUITE = CipherSuite.new(KEMId.DHKEM_X25519_HKDF_SHA256, KDFId.HKDF_SHA256, AEADId.AES256_GCM)
C_SUITE = c_hpke.Suite(c_hpke.KEM.X25519, c_hpke.KDF.HKDF_SHA256, c_hpke.AEAD.AES_256_GCM)


def H(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


# ------------------------------------------------------------------ identities

class TestIdentity:
    """TEST-ONLY identity with deterministic, PUBLIC private keys."""

    def __init__(self, name: str, x_sk: bytes, ed_seed: bytes, context: str):
        self.name = name
        self.x_sk = x_sk
        self.ed_seed = ed_seed
        self.context = context
        self.x_priv = c_x.X25519PrivateKey.from_private_bytes(x_sk)
        self.ed_priv = c_ed.Ed25519PrivateKey.from_private_bytes(ed_seed)
        self.x_pub = self.x_priv.public_key().public_bytes_raw()
        self.ed_pub = self.ed_priv.public_key().public_bytes_raw()

    @property
    def identity(self):
        return [1, self.x_pub, self.ed_pub]

    @property
    def identity_cbor(self) -> bytes:
        return enc(self.identity)

    @property
    def id_hash_input(self) -> bytes:
        return enc(["arqs-e2ee.identity", 1, self.identity])

    @property
    def identity_id(self) -> bytes:
        return H(self.id_hash_input)

    def sign(self, data: bytes) -> bytes:
        return self.ed_priv.sign(data)


# ------------------------------------------------------------------ COSE_Sign1

def sig_structure(protected: bytes, payload: bytes) -> bytes:
    return enc(["Signature1", protected, b"", payload])


def cose_sign1(signer: TestIdentity, payload: bytes, protected: bytes = PROTECTED,
               unprotected_enc: bytes = b"\xa0", tag: int | None = 18) -> dict:
    """Return parts and full bytes. unprotected_enc is pre-encoded CBOR."""
    ss = sig_structure(protected, payload)
    sig = signer.sign(ss)
    body = b"\x84" + enc(protected) + unprotected_enc + enc(payload) + enc(sig)
    full = (cbor.head(6, tag) + body) if tag is not None else body
    return {"protected": protected, "payload": payload, "sig_structure": ss, "signature": sig, "bytes": full}


def assemble_sign1(protected_item: bytes, unprotected_item: bytes, payload_item: bytes, sig_item: bytes,
                   array_head: bytes = b"\x84", tag_head: bytes | None = b"\xd2") -> bytes:
    """Assemble from pre-encoded items (for noncanonical variants)."""
    return (tag_head or b"") + array_head + protected_item + unprotected_item + payload_item + sig_item


# ------------------------------------------------------------------ payloads

def invitation_payload(inv_id: bytes, context: str, ident: TestIdentity, profiles=None) -> bytes:
    return enc(["arqs-e2ee.invitation", 1, inv_id, context, ident.identity,
                [PROFILE] if profiles is None else profiles])


def response_payload(inv_id: bytes, inv_hash: bytes, context: str, ident: TestIdentity, profile=PROFILE) -> bytes:
    return enc(["arqs-e2ee.response", 1, inv_id, inv_hash, context, ident.identity, profile])


def message_payload(context: str, rel_id: bytes, sender_id: bytes, recipient_id: bytes, msg_id: bytes,
                    payload: bytes, profile=PROFILE) -> bytes:
    return enc(["arqs-e2ee.message", 1, profile, context, rel_id, sender_id, recipient_id, msg_id, payload])


def relationship_input(inv_hash: bytes, resp_hash: bytes) -> bytes:
    return enc(["arqs-e2ee.relationship", 1, inv_hash, resp_hash])


def outer_header(recipient_id: bytes, version=1, profile=PROFILE) -> list:
    return [version, profile, recipient_id]


def hpke_info(header) -> bytes:
    return enc(["arqs-e2ee.hpke", header])


def artifact_text(b: bytes) -> str:
    return "e2ee1:" + base64.urlsafe_b64encode(b).decode().rstrip("=")


# ------------------------------------------------------------------ HPKE

def hpke_seal(recipient_x_pub: bytes, info: bytes, plaintext: bytes, ikm_e: bytes, aad: bytes = b"") -> dict:
    """RFC 9180 Base-mode single-shot seal via pyhpke with a DeriveKeyPair(ikmE) ephemeral key."""
    ekp = SUITE.kem.derive_key_pair(ikm_e)
    pkr = SUITE.kem.deserialize_public_key(recipient_x_pub)
    encap, ctx = SUITE.create_sender_context(pkr, info, eks=ekp)
    ct = ctx.seal(plaintext, aad)
    return {"ikm_e": ikm_e, "sk_e": ekp.private_key.to_private_bytes(), "pk_e": ekp.public_key.to_public_bytes(),
            "enc": encap, "ct": ct}


def provider_open(recipient: TestIdentity, enc_ct: bytes, info: bytes) -> bytes:
    """Cross-check with a second HPKE implementation (pyca/cryptography / OpenSSL)."""
    return C_SUITE.decrypt(enc_ct, recipient.x_priv, info=info)


# --- test-only re-statement of the RFC 9180 key schedule (crafting malicious envelopes only)

_KEM_SUITE_ID = b"KEM" + struct.pack(">H", 0x0020)
_HPKE_SUITE_ID = b"HPKE" + struct.pack(">HHH", 0x0020, 0x0001, 0x0002)


def _extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _expand(prk: bytes, info: bytes, n: int) -> bytes:
    return HKDFExpand(hashes.SHA256(), n, info).derive(prk)


def _lextract(suite_id: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return _extract(salt, b"HPKE-v1" + suite_id + label + ikm)


def _lexpand(suite_id: bytes, prk: bytes, label: bytes, info: bytes, n: int) -> bytes:
    return _expand(prk, struct.pack(">H", n) + b"HPKE-v1" + suite_id + label + info, n)


def crafted_key_schedule(dh: bytes, enc_bytes: bytes, pk_r: bytes, info: bytes) -> dict:
    kem_context = enc_bytes + pk_r
    eae_prk = _lextract(_KEM_SUITE_ID, b"", b"eae_prk", dh)
    shared = _lexpand(_KEM_SUITE_ID, eae_prk, b"shared_secret", kem_context, 32)
    psk_id_hash = _lextract(_HPKE_SUITE_ID, b"", b"psk_id_hash", b"")
    info_hash = _lextract(_HPKE_SUITE_ID, b"", b"info_hash", info)
    ks_context = b"\x00" + psk_id_hash + info_hash
    secret = _lextract(_HPKE_SUITE_ID, shared, b"secret", b"")
    key = _lexpand(_HPKE_SUITE_ID, secret, b"key", ks_context, 32)
    nonce = _lexpand(_HPKE_SUITE_ID, secret, b"base_nonce", ks_context, 12)
    return {"shared_secret": shared, "key": key, "base_nonce": nonce}


def crafted_hpke_seal(dh: bytes, enc_bytes: bytes, pk_r: bytes, info: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    ks = crafted_key_schedule(dh, enc_bytes, pk_r, info)
    return AESGCM(ks["key"]).encrypt(ks["base_nonce"], plaintext, aad)


def self_test_crafted(vector: dict) -> None:
    """Check the crafting schedule against an RFC 9180 companion vector and pyhpke."""
    h = bytes.fromhex
    skE = c_x.X25519PrivateKey.from_private_bytes(h(vector["skEm"]))
    dh = skE.exchange(c_x.X25519PublicKey.from_public_bytes(h(vector["pkRm"])))
    ks = crafted_key_schedule(dh, h(vector["enc"]), h(vector["pkRm"]), h(vector["info"]))
    assert ks["shared_secret"].hex() == vector["shared_secret"]
    assert ks["key"].hex() == vector["key"]
    assert ks["base_nonce"].hex() == vector["base_nonce"]
    e0 = vector["encryptions"][0]
    assert crafted_hpke_seal(dh, h(vector["enc"]), h(vector["pkRm"]), h(vector["info"]), h(e0["pt"]), h(e0["aad"])).hex() == e0["ct"]
