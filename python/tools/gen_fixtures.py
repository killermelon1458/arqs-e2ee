"""Reproducible fixture generator (TEST/FIXTURE TOOLING ONLY).

    python -I tools/gen_fixtures.py fixtures-out/v1

All private keys and HPKE ephemeral keys are derived from public labels and are
PUBLIC TEST-ONLY values. Deterministic HPKE encryption uses pyhpke's
DeriveKeyPair(ikmE) as the ephemeral key; the production library never accepts a
caller-supplied ephemeral key. Output is byte-identical across runs.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import pyhpke  # noqa: E402

from arqs_e2ee import cbor, crypto, wire  # noqa: E402
from arqs_e2ee.cbor import EMPTY_MAP, Tag  # noqa: E402
from arqs_e2ee.text import encode_artifact  # noqa: E402

FORMAT = "arqs-e2ee-python-fixtures/1"
CONTEXT = "org.arqs.e2ee.fixture"
OTHER_CONTEXT = "org.arqs.e2ee.other"
CREATED_MS = 1_800_000_000_000
LIFETIME_MS = 86_400_000
P = crypto.P
L = crypto.L
SUITE = pyhpke.CipherSuite.new(pyhpke.KEMId.DHKEM_X25519_HKDF_SHA256, pyhpke.KDFId.HKDF_SHA256,
                               pyhpke.AEADId.AES256_GCM)


def H(label: str) -> bytes:
    return hashlib.sha256(("arqs-e2ee python fixture v1: " + label).encode()).digest()


def hx(b: bytes) -> str:
    return b.hex()


class Party:
    def __init__(self, name: str) -> None:
        self.name = name
        self.x_priv = H(name + " x25519 private")
        self.ed_seed = H(name + " ed25519 seed")
        self.kem = crypto.KemPrivateKey(self.x_priv)
        self.sig = crypto.SigningKey(self.ed_seed)
        self.ident = wire.Identity(self.kem.public, self.sig.public)
        self.ident.validate()
        self.id = self.ident.identity_id

    def json(self) -> dict:
        return {
            "TEST_ONLY_x25519_private": hx(self.x_priv),
            "TEST_ONLY_ed25519_seed": hx(self.ed_seed),
            "x25519_public": hx(self.ident.x25519_public),
            "ed25519_public": hx(self.ident.ed25519_public),
            "identity_cbor": hx(cbor.encode(self.ident.value())),
            "identity_hash_input": hx(cbor.encode([wire.D_IDENTITY, 1, self.ident.value()])),
            "identity_id": hx(self.id),
        }


def det_seal(recipient_x: bytes, info: bytes, pt: bytes, label: str, aad: bytes = b"") -> tuple[bytes, bytes, bytes]:
    eks = SUITE.kem.derive_key_pair(H("ephemeral " + label))
    pkr = SUITE.kem.deserialize_public_key(recipient_x)
    enc, ctx = SUITE.create_sender_context(pkr, info=info, eks=eks)
    ct = ctx.seal(pt, aad=aad)
    return enc, ct, eks.private_key.to_private_bytes()


def sign1_raw(payload: bytes, key: crypto.SigningKey, protected: bytes = wire.PROTECTED) -> bytes:
    sig = key.sign(cbor.encode([wire.D_SIGNATURE1, protected, b"", payload]))
    return cbor.encode(Tag(18, [protected, EMPTY_MAP, payload, sig]))


def envelope_for(rcp: Party, signed: bytes, label: str, header_rid: bytes | None = None) -> bytes:
    rid = rcp.id if header_rid is None else header_rid
    enc, ct, _ = det_seal(rcp.kem.public, wire.hpke_info(rid), signed, label)
    return wire.encode_envelope(rid, enc + ct)


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def main(outdir: str) -> int:
    os.makedirs(outdir, exist_ok=True)
    A, B, C = Party("A"), Party("B"), Party("C")

    # ---- pairing transcript ----
    inv_id = H("invitation id")
    inv_payload = wire.invitation_payload(inv_id, CONTEXT, A.ident)
    inv_sigs = wire.sig_structure(inv_payload)
    inv_signed = wire.sign1(inv_payload, A.sig)
    inv_hash = crypto.sha256(inv_signed)
    resp_payload = wire.response_payload(inv_id, inv_hash, CONTEXT, B.ident)
    resp_signed = wire.sign1(resp_payload, B.sig)
    resp_hash = crypto.sha256(resp_signed)
    rel_input = cbor.encode([wire.D_RELATIONSHIP, 1, inv_hash, resp_hash])
    rel = wire.relationship_id(inv_signed, resp_signed)
    assert crypto.sha256(rel_input) == rel

    def message(snd: Party, rcp: Party, mid: bytes, payload: bytes, label: str, **over) -> dict:
        inner = wire.message_payload(over.get("context", CONTEXT), over.get("rel", rel), snd.id, rcp.id, mid, payload)
        signed = wire.sign1(inner, snd.sig)
        info = wire.hpke_info(rcp.id)
        enc, ct, ske = det_seal(rcp.kem.public, info, signed, label)
        env = wire.encode_envelope(rcp.id, enc + ct)
        return {
            "sender": snd.name, "recipient": rcp.name,
            "application_payload": hx(payload), "message_id": hx(mid),
            "inner_message_cbor": hx(inner),
            "sig_structure": hx(wire.sig_structure(inner)),
            "signature": hx(signed[-64:]),
            "signed_message": hx(signed),
            "outer_header_cbor": hx(cbor.encode(wire.outer_header(rcp.id))),
            "hpke_info": hx(info), "hpke_aad": "",
            "TEST_ONLY_hpke_ikmE": hx(H("ephemeral " + label)),
            "TEST_ONLY_hpke_skE": hx(ske),
            "enc": hx(enc), "ct": hx(ct), "envelope": hx(env),
            "replay_key": {"local_identity_id": hx(rcp.id), "relationship_id": hx(rel),
                           "sender_identity_id": hx(snd.id), "message_id": hx(mid)},
            "replay_digest": hx(crypto.sha256(inner)),
        }

    m1 = message(A, B, H("message 1")[:16], b"hello from A", "m1")
    m2 = message(B, A, H("message 2")[:16], b"", "m2")
    m3 = message(A, B, H("message 3")[:16], bytes(range(256)) * 4, "m3")

    transcript = {
        "format": FORMAT,
        "note": "All TEST_ONLY_* values are public test-only secrets. Never use them for real data.",
        "profile": wire.PROFILE, "context": CONTEXT,
        "invitation_created_ms": CREATED_MS, "invitation_lifetime_ms": LIFETIME_MS,
        "parties": {"A": A.json(), "B": B.json()},
        "cose_protected": hx(wire.PROTECTED),
        "invitation": {
            "invitation_id": hx(inv_id), "payload_cbor": hx(inv_payload), "sig_structure": hx(inv_sigs),
            "signature": hx(inv_signed[-64:]), "signed": hx(inv_signed), "text": encode_artifact(inv_signed),
            "invitation_hash": hx(inv_hash),
        },
        "response": {
            "payload_cbor": hx(resp_payload), "sig_structure": hx(wire.sig_structure(resp_payload)),
            "signature": hx(resp_signed[-64:]), "signed": hx(resp_signed), "text": encode_artifact(resp_signed),
            "response_hash": hx(resp_hash),
        },
        "relationship_hash_input": hx(rel_input), "relationship_id": hx(rel),
        "messages": [m1, m2, m3],
    }

    # ---- negative envelopes: ordered steps against B (paired) ----
    m1_signed = bytes.fromhex(m1["signed_message"])
    m1_env = bytes.fromhex(m1["envelope"])
    hdr = cbor.encode(wire.outer_header(B.id))
    ec = bytes.fromhex(m1["enc"]) + bytes.fromhex(m1["ct"])

    def env_raw(enc_ct_bytes: bytes, header: list | None = None) -> bytes:
        return cbor.encode([header or wire.outer_header(B.id), enc_ct_bytes])

    def inner_to_b(label: str, snd_key: crypto.SigningKey = A.sig, *, version=1, profile=wire.PROFILE,
                   context=CONTEXT, rel_=rel, sender=A.id, recipient=B.id, mid=None, payload=b"neg",
                   protected=wire.PROTECTED) -> bytes:
        mid = mid or H("neg mid " + label)[:16]
        inner = cbor.encode([wire.D_MESSAGE, version, profile, context, rel_, sender, recipient, mid, payload])
        return sign1_raw(inner, snd_key, protected)

    def enc_to_b(signed: bytes, label: str, aad: bytes = b"", info: bytes | None = None) -> bytes:
        e, c, _ = det_seal(B.kem.public, info if info is not None else wire.hpke_info(B.id), signed, label, aad)
        return env_raw(e + c)

    steps = []

    def step(name, env, outcome, category, receiver="B"):  # noqa: ANN001
        steps.append({"id": name, "receiver": receiver, "envelope": hx(env), "expected_outcome": outcome,
                      "expected_category": category})

    step("valid-m1", m1_env, "ACCEPTED", None)
    step("replay-same-envelope", m1_env, "DUPLICATE", None)
    step("same-signed-message-new-hpke", envelope_for(B, m1_signed, "m1-reencrypted"), "DUPLICATE", None)
    step("message-id-conflict", enc_to_b(inner_to_b("conflict", mid=bytes.fromhex(m1["message_id"]), payload=b"other"),
                                         "conflict"), "PERMANENT_REJECT", "MESSAGE_ID_CONFLICT")
    step("header-version-2", env_raw(ec, [2, wire.PROFILE, B.id]), "PERMANENT_REJECT", "UNSUPPORTED_VERSION")
    step("header-profile-unknown", env_raw(ec, [1, "hpke-ed25519.v2", B.id]), "PERMANENT_REJECT", "UNSUPPORTED_PROFILE")
    step("header-recipient-other", env_raw(ec, [1, wire.PROFILE, A.id]), "PERMANENT_REJECT", "WRONG_RECIPIENT")
    step("header-recipient-short", env_raw(ec, [1, wire.PROFILE, B.id[:31]]), "PERMANENT_REJECT", "INVALID_ENCODING")
    flipped = bytearray(ec)
    flipped[0] ^= 0x01
    step("enc-bitflip", env_raw(bytes(flipped)), "PERMANENT_REJECT", "DECRYPTION_FAILED")
    hb = bytearray(ec)
    hb[31] |= 0x80
    step("enc-high-bit", env_raw(bytes(hb)), "PERMANENT_REJECT", "INVALID_KEY")
    for i, u in enumerate(sorted(crypto.X25519_LOW_ORDER)):
        step(f"enc-low-order-{i}-{u.hex()[:8]}", env_raw(u + ec[32:]), "PERMANENT_REJECT", "INVALID_KEY")
    for name, val in (("p", P), ("p+1", P + 1), ("p+2^255-1", 2**255 - 1)):
        raw = val.to_bytes(32, "little")
        step(f"enc-noncanonical-{name}", env_raw(raw + ec[32:]), "PERMANENT_REJECT", "INVALID_KEY")
    nc = bytearray(ec)
    nc[40] ^= 0x01
    step("ct-bitflip", env_raw(bytes(nc)), "PERMANENT_REJECT", "DECRYPTION_FAILED")
    tg = bytearray(ec)
    tg[-1] ^= 0x01
    step("tag-bitflip", env_raw(bytes(tg)), "PERMANENT_REJECT", "DECRYPTION_FAILED")
    step("enc-ct-47-bytes", env_raw(ec[:47]), "PERMANENT_REJECT", "INVALID_ENCODING")
    step("trailing-byte", m1_env + b"\x00", "PERMANENT_REJECT", "INVALID_ENCODING")
    # noncanonical length: re-encode the enc||ct bstr head with a 4-byte length
    nonc = b"\x82" + hdr + b"\x5a" + len(ec).to_bytes(4, "big") + ec
    step("noncanonical-bstr-length", nonc, "PERMANENT_REJECT", "INVALID_ENCODING")
    step("indefinite-outer-array", b"\x9f" + hdr + cbor.encode(ec) + b"\xff", "PERMANENT_REJECT", "INVALID_ENCODING")
    step("indefinite-bstr", b"\x82" + hdr + b"\x5f" + cbor.encode(ec[:20]) + cbor.encode(ec[20:]) + b"\xff",
         "PERMANENT_REJECT", "INVALID_ENCODING")
    step("tagged-envelope", cbor.encode(Tag(24, [wire.outer_header(B.id), ec])), "PERMANENT_REJECT", "INVALID_ENCODING")
    step("envelope-three-elements", cbor.encode([wire.outer_header(B.id), ec, b""]), "PERMANENT_REJECT",
         "INVALID_ENCODING")
    step("float-version", b"\x82\x83\xf9\x3c\x00" + cbor.encode(wire.PROFILE) + cbor.encode(B.id) + cbor.encode(ec),
         "PERMANENT_REJECT", "INVALID_ENCODING")
    step("wrong-info", enc_to_b(m1_signed, "wrong-info", info=cbor.encode([wire.D_HPKE, [2, wire.PROFILE, B.id]])),
         "PERMANENT_REJECT", "DECRYPTION_FAILED")
    step("info-includes-enc-style", enc_to_b(m1_signed, "info-raw-header", info=hdr), "PERMANENT_REJECT",
         "DECRYPTION_FAILED")
    step("nonempty-aad", enc_to_b(m1_signed, "aad", aad=b"x"), "PERMANENT_REJECT", "DECRYPTION_FAILED")
    step("unknown-signer", enc_to_b(inner_to_b("unknown-signer", C.sig), "unknown-signer"), "PERMANENT_REJECT",
         "INVALID_SIGNATURE")
    step("inner-wrong-context", enc_to_b(inner_to_b("ctx", context=OTHER_CONTEXT), "ctx"), "PERMANENT_REJECT",
         "CONTEXT_MISMATCH")
    step("inner-wrong-recipient", enc_to_b(inner_to_b("rcp", recipient=A.id), "rcp"), "PERMANENT_REJECT",
         "WRONG_RECIPIENT")
    step("inner-unknown-relationship", enc_to_b(inner_to_b("rel", rel_=H("unknown rel")), "rel"), "PERMANENT_REJECT",
         "UNKNOWN_PEER")
    step("inner-sender-not-peer", enc_to_b(inner_to_b("snd", sender=C.id), "snd"), "PERMANENT_REJECT",
         "SENDER_MISMATCH")
    step("inner-version-2", enc_to_b(inner_to_b("v2", version=2), "v2"), "PERMANENT_REJECT", "UNSUPPORTED_VERSION")
    step("inner-profile-unknown", enc_to_b(inner_to_b("prof", profile="hpke-ed25519.v0"), "prof"),
         "PERMANENT_REJECT", "UNSUPPORTED_PROFILE")
    step("cose-alg-minus-8", enc_to_b(inner_to_b("alg8", protected=bytes.fromhex("a10127")), "alg8"),
         "PERMANENT_REJECT", "INVALID_ENCODING")
    inner_ok = cbor.encode([wire.D_MESSAGE, 1, wire.PROFILE, CONTEXT, rel, A.id, B.id, H("cose")[:16], b"x"])
    sig_ok = A.sig.sign(wire.sig_structure(inner_ok))
    step("cose-untagged", enc_to_b(cbor.encode([wire.PROTECTED, EMPTY_MAP, inner_ok, sig_ok]), "untag"),
         "PERMANENT_REJECT", "INVALID_ENCODING")
    step("cose-tag-98", enc_to_b(cbor.encode(Tag(98, [wire.PROTECTED, EMPTY_MAP, inner_ok, sig_ok])), "tag98"),
         "PERMANENT_REJECT", "INVALID_ENCODING")
    step("cose-unprotected-nonempty",
         enc_to_b(cbor.encode(Tag(18, [wire.PROTECTED, {4: b"\x01"}, inner_ok, sig_ok])), "unprot"),
         "PERMANENT_REJECT", "INVALID_ENCODING")
    step("cose-protected-extra-header",
         enc_to_b(sign1_raw(inner_ok, A.sig, cbor.encode({1: -19, 4: b"k"})), "prot-extra"),
         "PERMANENT_REJECT", "INVALID_ENCODING")
    detached = b"\xd2\x84" + cbor.encode(wire.PROTECTED) + b"\xa0\xf6" + cbor.encode(sig_ok)
    step("cose-detached-payload", enc_to_b(detached, "detached"), "PERMANENT_REJECT", "INVALID_ENCODING")
    s_int = int.from_bytes(sig_ok[32:], "little")
    sl = sig_ok[:32] + (s_int + L).to_bytes(32, "little")
    step("signature-S-plus-L", enc_to_b(cbor.encode(Tag(18, [wire.PROTECTED, EMPTY_MAP, inner_ok, sl])), "sl"),
         "PERMANENT_REJECT", "INVALID_SIGNATURE")
    bad_r = bytes.fromhex("0100000000000000000000000000000000000000000000000000000000000000") + sig_ok[32:]
    step("signature-small-order-R", enc_to_b(cbor.encode(Tag(18, [wire.PROTECTED, EMPTY_MAP, inner_ok, bad_r])),
                                             "smallR"), "PERMANENT_REJECT", "INVALID_SIGNATURE")
    payload_tstr = cbor.encode([wire.D_MESSAGE, 1, wire.PROFILE, CONTEXT, rel, A.id, B.id, H("tstr")[:16], "x"])
    step("inner-payload-tstr", enc_to_b(sign1_raw(payload_tstr, A.sig), "tstr"), "PERMANENT_REJECT",
         "INVALID_ENCODING")
    step("valid-m3-binary-1KiB", bytes.fromhex(m3["envelope"]), "ACCEPTED", None)
    # A re-encrypts B's... (signed plaintext addressed to B, re-encrypted to A by B): receiver A
    e, c, _ = det_seal(A.kem.public, wire.hpke_info(A.id), m1_signed, "reencrypt-to-A")
    step("signed-for-B-reencrypted-to-A", wire.encode_envelope(A.id, e + c), "PERMANENT_REJECT", "WRONG_RECIPIENT",
         receiver="A")
    step("valid-m2-empty-payload", bytes.fromhex(m2["envelope"]), "ACCEPTED", None, receiver="A")
    steps.append({"id": "revoke-at-B", "action": "revoke", "receiver": "B"})
    m4 = message(A, B, H("message 4")[:16], b"after revoke", "m4")
    step("after-revoke", bytes.fromhex(m4["envelope"]), "PERMANENT_REJECT", "PEER_REVOKED")
    step("old-accepted-after-revoke", m1_env, "PERMANENT_REJECT", "PEER_REVOKED")

    # ---- negative artifacts: inspect at B (context CONTEXT); valid=false expected ----
    arts = []

    def art(name, text, valid, category):  # noqa: ANN001
        arts.append({"id": name, "text": text, "expected_valid": valid, "expected_category": category})

    def inv_signed_with(payload: bytes, key=A.sig, protected=wire.PROTECTED) -> bytes:  # noqa: ANN001
        return sign1_raw(payload, key, protected)

    good = encode_artifact(inv_signed)
    art("valid-invitation", good, True, None)
    art("valid-response", encode_artifact(resp_signed), True, None)
    body = good[len("e2ee1:"):]
    art("text-missing-prefix", body, False, "INVALID_ARTIFACT")
    art("text-uppercase-prefix", "E2EE1:" + body, False, "INVALID_ARTIFACT")
    art("text-padded", good + "=" * max(1, -len(body) % 4), False, "INVALID_ARTIFACT")
    art("text-internal-space", good[:20] + " " + good[20:], False, "INVALID_ARTIFACT")
    std = base64.b64encode(inv_signed).rstrip(b"=").decode()
    assert std != body, "fixture invitation must exercise the standard alphabet"
    art("text-std-alphabet", "e2ee1:" + std, False, "INVALID_ARTIFACT")
    # noncanonical unused bits: change last char to one differing only in unused bits
    alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    rem = len(inv_signed) % 3
    if rem:
        last = alpha.index(body[-1])
        bad = alpha[last | (0x0F if rem == 1 else 0x03)]
        art("text-noncanonical-unused-bits", "e2ee1:" + body[:-1] + bad, False, "INVALID_ARTIFACT")
    art("text-trimmed-exterior-whitespace-ok", " \t\r\n" + good + "\n", True, None)
    art("text-nonascii", good + "é", False, "INVALID_ARTIFACT")
    art("text-length-mod4-1", good + "A", False, "INVALID_ARTIFACT")
    art("cose-alg-minus-8", encode_artifact(inv_signed_with(inv_payload, protected=bytes.fromhex("a10127"))), False,
        "INVALID_ARTIFACT")
    psig = A.sig.sign(wire.sig_structure(inv_payload))
    art("cose-untagged", encode_artifact(cbor.encode([wire.PROTECTED, EMPTY_MAP, inv_payload, psig])), False,
        "INVALID_ARTIFACT")
    art("cose-wrong-tag", encode_artifact(cbor.encode(Tag(17, [wire.PROTECTED, EMPTY_MAP, inv_payload, psig]))),
        False, "INVALID_ARTIFACT")
    art("cose-unprotected-header", encode_artifact(cbor.encode(Tag(18, [wire.PROTECTED, {4: b"k"}, inv_payload, psig]))),
        False, "INVALID_ARTIFACT")
    art("cose-detached", encode_artifact(b"\xd2\x84" + cbor.encode(wire.PROTECTED) + b"\xa0\xf6" + cbor.encode(psig)),
        False, "INVALID_ARTIFACT")
    art("cose-sig-63", encode_artifact(cbor.encode(Tag(18, [wire.PROTECTED, EMPTY_MAP, inv_payload, psig[:63]]))),
        False, "INVALID_ARTIFACT")
    sl = psig[:32] + (int.from_bytes(psig[32:], "little") + L).to_bytes(32, "little")
    art("signature-S-plus-L", encode_artifact(cbor.encode(Tag(18, [wire.PROTECTED, EMPTY_MAP, inv_payload, sl]))),
        False, "INVALID_SIGNATURE")
    art("trailing-byte", encode_artifact(inv_signed + b"\x00"), False, "INVALID_ARTIFACT")
    art("tampered-payload", encode_artifact(cbor.encode(Tag(18, [wire.PROTECTED, EMPTY_MAP,
        wire.invitation_payload(H("other id"), CONTEXT, A.ident), psig]))), False, "INVALID_SIGNATURE")

    def inv_variant(name, items, category):  # noqa: ANN001
        art(name, encode_artifact(inv_signed_with(cbor.encode(items))), False, category)

    idv = A.ident.value()
    inv_variant("invitation-version-2", [wire.D_INVITATION, 2, inv_id, CONTEXT, idv, [wire.PROFILE]],
                "UNSUPPORTED_VERSION")
    inv_variant("profiles-two", [wire.D_INVITATION, 1, inv_id, CONTEXT, idv, [wire.PROFILE, "x"]],
                "UNSUPPORTED_PROFILE")
    inv_variant("profiles-empty", [wire.D_INVITATION, 1, inv_id, CONTEXT, idv, []], "UNSUPPORTED_PROFILE")
    inv_variant("profiles-wrong", [wire.D_INVITATION, 1, inv_id, CONTEXT, idv, ["hpke-ed25519.v2"]],
                "UNSUPPORTED_PROFILE")
    inv_variant("profile-not-array", [wire.D_INVITATION, 1, inv_id, CONTEXT, idv, wire.PROFILE], "INVALID_ARTIFACT")
    inv_variant("identity-version-2", [wire.D_INVITATION, 1, inv_id, CONTEXT, [2, idv[1], idv[2]], [wire.PROFILE]],
                "UNSUPPORTED_VERSION")
    inv_variant("invitation-id-31", [wire.D_INVITATION, 1, inv_id[:31], CONTEXT, idv, [wire.PROFILE]],
                "INVALID_ARTIFACT")
    inv_variant("context-invalid-chars", [wire.D_INVITATION, 1, inv_id, "-bad", idv, [wire.PROFILE]],
                "INVALID_ARTIFACT")
    inv_variant("context-too-long", [wire.D_INVITATION, 1, inv_id, "a" * 129, idv, [wire.PROFILE]],
                "INVALID_ARTIFACT")
    inv_variant("context-mismatch", [wire.D_INVITATION, 1, inv_id, OTHER_CONTEXT, idv, [wire.PROFILE]],
                "CONTEXT_MISMATCH")
    inv_variant("wrong-domain", ["arqs-e2ee.invitatioN", 1, inv_id, CONTEXT, idv, [wire.PROFILE]], "INVALID_ARTIFACT")
    inv_variant("extra-element", [wire.D_INVITATION, 1, inv_id, CONTEXT, idv, [wire.PROFILE], 0], "INVALID_ARTIFACT")
    for i, u in enumerate(sorted(crypto.X25519_LOW_ORDER)):
        inv_variant(f"x25519-low-order-{i}", [wire.D_INVITATION, 1, inv_id, CONTEXT, [1, u, idv[2]], [wire.PROFILE]],
                    "INVALID_KEY")
    xh = bytearray(idv[1])
    xh[31] |= 0x80
    inv_variant("x25519-high-bit", [wire.D_INVITATION, 1, inv_id, CONTEXT, [1, bytes(xh), idv[2]], [wire.PROFILE]],
                "INVALID_KEY")
    inv_variant("x25519-u-equals-p", [wire.D_INVITATION, 1, inv_id, CONTEXT, [1, P.to_bytes(32, "little"), idv[2]],
                                      [wire.PROFILE]], "INVALID_KEY")
    for i, a in enumerate(sorted(crypto.ED25519_SMALL_ORDER | crypto.ED25519_X0_SIGN1)):
        pl = cbor.encode([wire.D_INVITATION, 1, inv_id, CONTEXT, [1, idv[1], a], [wire.PROFILE]])
        art(f"ed25519-small-order-or-x0-A-{i}", encode_artifact(cbor.encode(Tag(18, [wire.PROTECTED, EMPTY_MAP, pl,
            A.sig.sign(wire.sig_structure(pl))]))), False, "INVALID_KEY")
    ync = (P + 1).to_bytes(32, "little")  # y = p+1 (noncanonical encoding of y=1)
    pl = cbor.encode([wire.D_INVITATION, 1, inv_id, CONTEXT, [1, idv[1], ync], [wire.PROFILE]])
    art("ed25519-noncanonical-A", encode_artifact(cbor.encode(Tag(18, [wire.PROTECTED, EMPTY_MAP, pl,
        A.sig.sign(wire.sig_structure(pl))]))), False, "INVALID_KEY")
    art("signed-by-other-key", encode_artifact(inv_signed_with(inv_payload, C.sig)), False, "INVALID_SIGNATURE")
    # responses
    art("response-wrong-profile", encode_artifact(sign1_raw(cbor.encode(
        [wire.D_RESPONSE, 1, inv_id, inv_hash, CONTEXT, B.ident.value(), "hpke-ed25519.v2"]), B.sig)), False,
        "UNSUPPORTED_PROFILE")
    art("response-hash-31", encode_artifact(sign1_raw(cbor.encode(
        [wire.D_RESPONSE, 1, inv_id, inv_hash[:31], CONTEXT, B.ident.value(), wire.PROFILE]), B.sig)), False,
        "INVALID_ARTIFACT")

    # ---- pairing rejections at A (before completing with the valid response) ----
    pair_neg = []

    def pn(name, signed, category):  # noqa: ANN001
        pair_neg.append({"id": name, "text": encode_artifact(signed), "approve": hx(B.id),
                         "expected_category": category})

    pn("response-wrong-invitation-hash", sign1_raw(wire.response_payload(inv_id, H("x"), CONTEXT, B.ident), B.sig),
       "PAIRING_CONFLICT")
    pn("response-unknown-invitation", sign1_raw(wire.response_payload(H("y"), inv_hash, CONTEXT, B.ident), B.sig),
       "UNKNOWN_INVITATION")
    pn("response-self-pairing", sign1_raw(wire.response_payload(inv_id, inv_hash, CONTEXT, A.ident), A.sig),
       "PAIRING_CONFLICT")
    pn("response-invitation-instead", inv_signed, "INVALID_ARTIFACT")

    framing = {
        "format": FORMAT,
        "cases": [
            {"value": "C({1: -19})", "hex": cbor.encode({1: -19}).hex()},
            {"value": "protected header as bstr", "hex": cbor.encode(wire.PROTECTED).hex()},
            {"value": "empty external AAD", "hex": cbor.encode(b"").hex()},
            {"value": "empty unprotected map", "hex": cbor.encode(EMPTY_MAP).hex()},
            {"value": "COSE tag 18 + 4-array header", "hex": cbor.encode(Tag(18, [0, 0, 0, 0])).hex()[:4]},
            {"value": "C([\"Signature1\", h'a10132', h'', h'00'])", "hex": wire.sig_structure(b"\x00").hex()},
        ],
    }

    files = {
        "transcript.json": transcript,
        "negative_envelopes.json": {"format": FORMAT, "setup": "paired transcript (A initiator, B responder)",
                                    "steps": steps},
        "negative_artifacts.json": {"format": FORMAT, "inspector": "B", "cases": arts},
        "negative_pairing.json": {"format": FORMAT, "completer": "A", "cases": pair_neg},
        "framing.json": framing,
    }
    for name, obj in files.items():
        with open(os.path.join(outdir, name), "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=1, ensure_ascii=True)
            f.write("\n")
    manifest = {"format": FORMAT, "generator": "python/tools/gen_fixtures.py",
                "generator_dependencies": {"pyhpke": pyhpke.__version__ if hasattr(pyhpke, "__version__") else "0.6.5",
                                           "cryptography": __import__("cryptography").__version__,
                                           "PyNaCl": __import__("nacl").__version__},
                "files": {n: hashlib.sha256(open(os.path.join(outdir, n), "rb").read()).hexdigest() for n in files}}
    with open(os.path.join(outdir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=1)
        f.write("\n")
    print(json.dumps({"written": sorted(files) + ["manifest.json"], "envelope_steps": len(steps),
                      "artifact_cases": len(arts), "pairing_cases": len(pair_neg)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
