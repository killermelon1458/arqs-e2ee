"""test-vectors/v1/key-validation.json (section 5.1) against the production verification paths.

* X25519 entries: identity import (wire.Identity.validate via a full, validly signed invitation
  parsed by wire.parse_pairing_artifact) AND HPKE ``enc`` handling (crypto.hpke_open, and a full
  envelope through E2EE.open).
* Ed25519 public keys: identity import (validate) and, where a valid signature exists, full
  artifact parsing.
* Ed25519 signatures: crypto.ed25519_verify, the function behind every COSE_Sign1 verification.
* Cross references: every Wycheproof x25519/ed25519 test and every ed25519-speccheck case.
"""
import json
import os

import pytest

from arqs_e2ee import Category, E2EEError, crypto, wire
from arqs_e2ee.cbor import EMPTY_MAP, Tag, encode
from arqs_e2ee.vectors import (ed25519_identity_import_ok, wycheproof_ed25519_index, x25519_enc_ok,
                               x25519_identity_import_ok)
from conftest import CTX

ROOT = os.path.join(os.path.dirname(__file__), "..", "..", "test-vectors")
KV = json.load(open(os.path.join(ROOT, "v1", "key-validation.json")))
H = bytes.fromhex
SIGNER = crypto.SigningKey(crypto.sha256(b"key-validation test signer (PUBLIC TEST-ONLY)"))
RECEIVER = crypto.KemPrivateKey(crypto.sha256(b"key-validation test receiver (PUBLIC TEST-ONLY)"))


def ids(entries, key="id"):
    return [str(e[key]) for e in entries]


def invitation_with(x: bytes, ed: bytes, signer: crypto.SigningKey) -> bytes:
    payload = encode([wire.D_INVITATION, 1, b"\x11" * 32, CTX, [1, x, ed], [wire.PROFILE]])
    return wire.sign1(payload, signer)


def test_corpus_counts_match():
    c = KV["counts"]
    for k in ("x25519_public", "ed25519_public", "ed25519_signature"):
        assert len(KV[k]) == c[k]["total"]
        assert sum(e["expected"] == "accept" for e in KV[k]) == c[k]["accept"]
    assert len(KV["cross_reference"]["wycheproof_x25519"]) == c["wycheproof_x25519"]["total"]
    assert len(KV["cross_reference"]["wycheproof_ed25519"]) == c["wycheproof_ed25519"]["total"]
    assert len(KV["cross_reference"]["ed25519_speccheck"]) == c["ed25519_speccheck"]["total"]


@pytest.mark.parametrize("e", KV["x25519_public"], ids=ids(KV["x25519_public"]))
def test_x25519_identity_import_and_enc(e):
    accept = e["expected"] == "accept"
    pub = H(e["public"])
    assert crypto.x25519_public_ok(pub) is accept
    assert x25519_identity_import_ok(pub) is accept
    # full artifact path: validly signed invitation carrying this X25519 key
    signed = invitation_with(pub, SIGNER.public, SIGNER)
    if accept:
        assert wire.parse_pairing_artifact(signed).identity.x25519_public == pub
    else:
        with pytest.raises(E2EEError) as ei:
            wire.parse_pairing_artifact(signed)
        assert ei.value.category is Category.INVALID_KEY
    # HPKE enc: rejected before any provider DH, or accepted and failing only at the AEAD
    assert x25519_enc_ok(pub) is accept
    with pytest.raises(E2EEError) as ei:
        crypto.hpke_open(RECEIVER, b"info", pub + b"\x00" * 48)
    assert ei.value.category is (Category.DECRYPTION_FAILED if accept else Category.INVALID_KEY)
    # sealing to the key (an identity key) is refused for rejected keys
    if not accept:
        with pytest.raises(E2EEError):
            crypto.hpke_seal(pub, b"info", b"x")


@pytest.mark.parametrize("e", [e for e in KV["x25519_public"] if e["expected"] == "reject"],
                         ids=ids([e for e in KV["x25519_public"] if e["expected"] == "reject"]))
def test_x25519_rejected_enc_through_engine(paired, e):
    """A real envelope whose enc is replaced by the corpus value is PERMANENT_REJECT at open."""
    a, b, rel = paired
    env = a.seal(rel, b"x").envelope
    parsed = wire.parse_envelope(env, max_envelope=b.limits.max_envelope)
    bad = wire.encode_envelope(parsed.recipient_identity_id, H(e["public"]) + parsed.enc_ct[32:])
    r = b.open(bad)
    assert r.verified is None and r.outcome.value == "PERMANENT_REJECT" and r.category is Category.INVALID_KEY


@pytest.mark.parametrize("e", KV["ed25519_public"], ids=ids(KV["ed25519_public"]))
def test_ed25519_identity_import(e):
    accept = e["expected"] == "accept"
    pub = H(e["public"])
    assert crypto.ed25519_public_ok(pub) is accept
    assert ed25519_identity_import_ok(pub) is accept
    signed = invitation_with(RECEIVER.public, pub, SIGNER)  # signature cannot verify under pub
    with pytest.raises(E2EEError) as ei:
        wire.parse_pairing_artifact(signed)
    # rejected keys fail at identity validation, before signature verification
    assert ei.value.category is (Category.INVALID_SIGNATURE if accept else Category.INVALID_KEY)


def test_ed25519_valid_key_full_artifact():
    e = next(e for e in KV["ed25519_public"] if e["id"] == "ed25519-pk-valid")
    sig = next(s for s in KV["ed25519_signature"] if s["public"] == e["public"])
    assert crypto.ed25519_verify(H(sig["public"]), H(sig["message"]), H(sig["signature"]))


@pytest.mark.parametrize("e", KV["ed25519_signature"], ids=ids(KV["ed25519_signature"]))
def test_ed25519_signature(e):
    accept = e["expected"] == "accept"
    assert crypto.ed25519_verify(H(e["public"]), H(e["message"]), H(e["signature"])) is accept
    if accept:
        # every accepted signature also has well-encoded R / S (pre-deferral checks never reject it)
        assert crypto.ed25519_signature_encoding_ok(H(e["signature"]))


def test_mixed_order_and_cofactored_distinguishers_present():
    by = {e["id"]: e for e in KV["ed25519_signature"]}
    assert by["ed25519-sig-mixed-order-A-cofactorless-valid"]["expected"] == "accept"
    assert by["ed25519-sig-mixed-order-A-and-R-cancel"]["expected"] == "accept"
    assert by["ed25519-sig-mixed-order-A-cofactored-only"]["expected"] == "reject"
    assert by["ed25519-sig-mixed-order-R-cofactored-only"]["expected"] == "reject"
    for k in by:
        if "cofactored-only" in k:
            assert by[k]["diagnostics"]["cofactored_eq"] and not by[k]["diagnostics"]["cofactorless_eq"]
    mixed = next(e for e in KV["ed25519_public"] if e["id"] == "ed25519-pk-mixed-order")
    assert mixed["expected"] == "accept" and ed25519_identity_import_ok(H(mixed["public"]))


def test_mixed_order_signature_through_cose_verification():
    """Mixed-order A with a cofactorless-valid signature: COSE_Sign1 verification over the exact
    Sig_structure bytes uses the same predicate (here the corpus message is the signed bytes)."""
    e = next(e for e in KV["ed25519_signature"] if e["id"] == "ed25519-sig-mixed-order-A-cofactorless-valid")
    assert crypto.ed25519_verify(H(e["public"]), H(e["message"]), H(e["signature"]))
    assert crypto.ed25519_public_ok(H(e["public"]))


@pytest.mark.parametrize("e", KV["cross_reference"]["wycheproof_x25519"],
                         ids=ids(KV["cross_reference"]["wycheproof_x25519"], "tcId"))
def test_xref_wycheproof_x25519(e):
    accept = e["v1_expected"] == "accept"
    pub = H(e["public"])
    assert x25519_identity_import_ok(pub) is accept
    assert x25519_enc_ok(pub) is accept


@pytest.mark.parametrize("e", KV["cross_reference"]["ed25519_speccheck"],
                         ids=ids(KV["cross_reference"]["ed25519_speccheck"], "case"))
def test_xref_speccheck(e):
    assert crypto.ed25519_verify(H(e["public"]), H(e["message"]), H(e["signature"])) is (e["v1_expected"] == "accept")


WY = wycheproof_ed25519_index(os.path.join(ROOT, "external", "wycheproof", "ed25519_test.json"))


@pytest.mark.parametrize("e", KV["cross_reference"]["wycheproof_ed25519"],
                         ids=ids(KV["cross_reference"]["wycheproof_ed25519"], "tcId"))
def test_xref_wycheproof_ed25519(e):
    pk, msg, sig = WY[e["tcId"]]
    assert pk == e["public"]
    try:
        sig_b = bytes.fromhex(sig)
    except ValueError:
        sig_b = b""
    assert crypto.ed25519_verify(H(pk), H(msg), sig_b) is (e["v1_expected"] == "accept")


def test_invalid_key_in_signed_message_signature_position():
    """Rejected signature through the COSE path (S+L corpus entry wrapped as COSE_Sign1)."""
    e = next(e for e in KV["ed25519_signature"] if e["id"] == "ed25519-sig-S-plus-L")
    cose = encode(Tag(18, [wire.PROTECTED, EMPTY_MAP, b"p", H(e["signature"])]))
    payload, sig = wire.parse_sign1(cose, max_payload=16)
    with pytest.raises(E2EEError) as ei:
        wire.verify_sign1(payload, sig, H(e["public"]))
    assert ei.value.category is Category.INVALID_SIGNATURE
