#!/usr/bin/env python3
"""Generate the ARQS E2EE V1 interoperability fixtures (TEST TOOLING ONLY).

    .venv/bin/python -I test-vectors/generator/gen_fixtures.py

Writes test-vectors/v1/{valid,negative-artifacts,negative-text,
negative-envelopes,sequences}.json and test-vectors/v1/cddl-instances/*.cbor.
Deterministic: all keys, IDs and HPKE ephemeral keys are derived from fixed
public labels (see vecgen/common.py); running twice yields identical bytes.

Expected outcomes are taken from PROTOCOL_V1.md Draft Revision 4 (section refs
in each case; Revision 3 added the s8.2.1 pre-deferral validation, the inner
payload limit and the s4.3 exterior-whitespace bound; Revision 4 makes exterior
trimming mandatory and states that R curve-point decodability is not a
pre-deferral check). Where the specification leaves behaviour open, the case says
`implementation-defined` and cites the finding in docs/findings/spec.md.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import cbor2  # noqa: E402  (cross-check decoder only)
from cryptography.hazmat.primitives.asymmetric import x25519 as c_x  # noqa: E402

from vecgen import cbor, oracle_ed25519 as oe, oracle_x25519 as ox  # noqa: E402
from vecgen import protocol as P  # noqa: E402
from vecgen.cbor import Raw, Tag, enc  # noqa: E402
from vecgen.common import TEST_ONLY_NOTICE, V1_DIR, hx, seed, tool_versions, write_json  # noqa: E402

CTX = "org.arqs.e2ee.test-vectors"
SCHEMA_ID = "arqs-e2ee-v1/fixtures/1"
CDDL_DIR = os.path.join(V1_DIR, "cddl-instances")
H = P.H
p = ox.p

cddl_instances: list[dict] = []  # {"file","entry","expect_valid","case"}


def cddl_instance(case_id: str, entry: str, data: bytes, expect_valid: bool) -> dict:
    fn = "%s.cbor" % case_id
    with open(os.path.join(CDDL_DIR, fn), "wb") as f:
        f.write(data)
    rec = {"file": fn, "entry": entry, "expect_valid": expect_valid, "case": case_id}
    cddl_instances.append(rec)
    return {"entry": entry, "expect_valid": expect_valid, "instance": "cddl-instances/" + fn}


def canonical_roundtrip(b: bytes) -> bool:
    """Cross-check with cbor2 that b is a single item that re-encodes identically under our encoder."""
    try:
        v = cbor2.loads(b, allow_indefinite=False, allow_duplicate_keys=False)
    except Exception:
        return False

    def conv(x):
        if isinstance(x, cbor2.CBORTag):
            return Tag(x.tag, conv(x.value))
        if isinstance(x, (list, tuple)):
            return [conv(i) for i in x]
        if hasattr(x, "items"):
            return {conv(k): conv(v) for k, v in x.items()}
        if isinstance(x, (bool, float)) or x is None:
            raise TypeError
        return x
    try:
        return enc(conv(v)) == b
    except Exception:
        return False


# ============================================================ identities & valid set

A = P.TestIdentity("A", seed("identity A x25519"), seed("identity A ed25519"), CTX)
B = P.TestIdentity("B", seed("identity B x25519"), seed("identity B ed25519"), CTX)
C = P.TestIdentity("C", seed("identity C x25519"), seed("identity C ed25519"), CTX)
M = P.TestIdentity("M", seed("identity M (unrelated signer) x25519"), seed("identity M ed25519"), CTX)
IDS = {"A": A, "B": B, "C": C, "M": M}


def ident_json(i: P.TestIdentity) -> dict:
    return {
        "context": i.context,
        "x25519_private": hx(i.x_sk),
        "ed25519_private_seed": hx(i.ed_seed),
        "x25519_public": hx(i.x_pub),
        "ed25519_public": hx(i.ed_pub),
        "identity_cbor": hx(i.identity_cbor),
        "identity_hash_input": hx(i.id_hash_input),
        "identity_id": hx(i.identity_id),
    }


def make_invitation(inviter: P.TestIdentity, label: str):
    inv_id = seed("invitation id " + label)
    payload = P.invitation_payload(inv_id, inviter.context, inviter)
    s = P.cose_sign1(inviter, payload)
    return inv_id, s


def make_response(responder: P.TestIdentity, inv_id: bytes, inv_bytes: bytes):
    payload = P.response_payload(inv_id, H(inv_bytes), responder.context, responder)
    return P.cose_sign1(responder, payload)


def sign_json(s: dict) -> dict:
    return {"payload_cbor": hx(s["payload"]), "protected": hx(s["protected"]), "unprotected": "a0",
            "external_aad": "", "sig_structure": hx(s["sig_structure"]), "signature": hx(s["signature"]),
            "signed_bytes": hx(s["bytes"]), "sha256": hx(H(s["bytes"]))}


INV_ID, INV = make_invitation(A, "A->B")
RESP = make_response(B, INV_ID, INV["bytes"])
REL_INPUT = P.relationship_input(H(INV["bytes"]), H(RESP["bytes"]))
REL = H(REL_INPUT)
# second relationship: C invites B, B responds (for cross-relationship replay tests)
INV2_ID, INV2 = make_invitation(C, "C->B")
RESP2 = make_response(B, INV2_ID, INV2["bytes"])
REL2 = H(P.relationship_input(H(INV2["bytes"]), H(RESP2["bytes"])))
# competing valid response by C to A's invitation (for consumed-invitation conflict)
RESP_C = make_response(C, INV_ID, INV["bytes"])
# pending invitations owned by B and C (to make PAIRING_DEFERRED eligible)
BINV_ID, BINV = make_invitation(B, "B pending")
CINV_ID, CINV = make_invitation(C, "C pending")


def make_message(sender, recipient, rel, label, payload, msg_id=None, ikm_label=None, **kw):
    msg_id = msg_id if msg_id is not None else seed("message id " + label, 16)
    inner = P.message_payload(sender.context, rel, sender.identity_id, recipient.identity_id, msg_id, payload)
    s = P.cose_sign1(sender, inner)
    header = P.outer_header(recipient.identity_id)
    info = P.hpke_info(header)
    h = P.hpke_seal(recipient.x_pub, info, s["bytes"], seed("hpke ikmE " + (ikm_label or label)))
    env = enc([header, h["enc"] + h["ct"]])
    # independent cross-check: OpenSSL HPKE opens what pyhpke sealed
    assert P.provider_open(recipient, h["enc"] + h["ct"], info) == s["bytes"]
    return {"label": label, "sender": sender, "recipient": recipient, "rel": rel, "msg_id": msg_id,
            "payload": payload, "inner": inner, "signed": s, "header": header, "info": info, "hpke": h, "envelope": env}


M1 = make_message(A, B, REL, "m1 A->B", b"hello B, from A (public test-only payload)")
M2 = make_message(B, A, REL, "m2 B->A", bytes(range(256)))
M3 = make_message(A, B, REL, "m3 A->B empty", b"")
M1_REENC = make_message(A, B, REL, "m1 A->B", M1["payload"], msg_id=M1["msg_id"], ikm_label="m1 re-encryption")
M1_CONFLICT = make_message(A, B, REL, "m1 conflict", b"different content, same message id", msg_id=M1["msg_id"])
M_CB = make_message(C, B, REL2, "m4 C->B same id as m1", M1["payload"], msg_id=M1["msg_id"])
M64 = make_message(A, B, REL, "m5 A->B 64 bytes", bytes([0x41]) * 64)
M65 = make_message(A, B, REL, "m6 A->B 65 bytes", bytes([0x42]) * 65)

assert M1_REENC["signed"]["bytes"] == M1["signed"]["bytes"] and M1_REENC["envelope"] != M1["envelope"]


def message_json(m) -> dict:
    h = m["hpke"]
    return {
        "label": m["label"], "sender": m["sender"].name, "recipient": m["recipient"].name,
        "relationship_id": hx(m["rel"]), "message_id": hx(m["msg_id"]), "application_payload": hx(m["payload"]),
        "inner_message_cbor": hx(m["inner"]),
        "signed_message": sign_json(m["signed"]),
        "outer_header_cbor": hx(enc(m["header"])), "hpke_info": hx(m["info"]), "hpke_aad": "",
        "hpke_suite": {"mode": 0, "kem_id": 32, "kdf_id": 1, "aead_id": 2},
        "hpke_ikm_e": hx(h["ikm_e"]), "hpke_sk_e": hx(h["sk_e"]), "hpke_pk_e": hx(h["pk_e"]),
        "enc": hx(h["enc"]), "ct": hx(h["ct"]), "enc_and_ct": hx(h["enc"] + h["ct"]),
        "envelope": hx(m["envelope"]), "envelope_sha256": hx(H(m["envelope"])),
        "replay_key": {"local_identity_id": hx(m["recipient"].identity_id), "relationship_id": hx(m["rel"]),
                       "sender_identity_id": hx(m["sender"].identity_id), "message_id": hx(m["msg_id"])},
        "replay_digest": hx(H(m["inner"])),
    }


# ============================================================ states

STATES = {
    "B-fresh": "Receiver B: identity B (context %s) only; no relationships, no invitations, empty replay ledger." % CTX,
    "A-pending": "Receiver A: identity A with invitation `valid.invitation` PENDING (unexpired, reliable clock); no relationships.",
    "paired": "Both A and B hold relationship `valid.relationship.relationship_id` ACTIVE (A initiator, B responder) "
              "with the pinned peer keys from the valid set; empty replay ledgers; no pending invitations.",
    "paired-plus-pending": "As `paired`, and the receiver additionally has its own invitation PENDING "
                           "(B: `valid.pending_invitations.B`; A: none used).",
    "paired-revoked": "As `paired`, but the receiver has REVOKED the relationship (tombstone retained); no pending invitations.",
    "paired-revoked-plus-pending": "As `paired-revoked`, and receiver B has `valid.pending_invitations.B` PENDING.",
    "B-unpaired-pending": "Receiver B: no relationships; B's own invitation `valid.pending_invitations.B` PENDING.",
    "C-fresh": "Receiver C: identity C only; no relationships or invitations.",
    "C-unpaired-pending": "Receiver C: no relationships; C's own invitation `valid.pending_invitations.C` PENDING.",
    "B-two-relationships": "Receiver B holds both `valid.relationship` (with A) and `valid.relationship_2` (with C) ACTIVE.",
}


# ============================================================ case helpers

def case(cid, op, receiver, state, desc, data=None, text=None, expected=None, defects=(), refs=(),
         cddl=None, signature_valid=None, plaintext=None, limits=None, notes=None):
    c = {"id": cid, "description": desc, "operation": op, "receiver": receiver, "state": state}
    if data is not None:
        c["input_hex"] = hx(data)
        c["outer_cbor_canonical"] = canonical_roundtrip(data)
    if text is not None:
        c["input_text"] = text
    if plaintext is not None:
        c["hpke_plaintext_hex"] = hx(plaintext)
    if limits:
        c["receiver_limits"] = limits
    c["expected"] = expected
    c["defects"] = list(defects)
    c["spec_refs"] = list(refs)
    c["signature_valid"] = signature_valid
    if cddl:
        c["cddl"] = cddl
    if notes:
        c["notes"] = notes
    return c


def rej(stage, categories, rejected_by=None):
    return {"result": "reject", "stage": stage, "category_hint": list(categories),
            **({"rejected_by": rejected_by} if rejected_by else {})}


def outcome(o, categories=(), stage=None):
    d = {"outcome": o, "category_hint": list(categories)}
    if stage:
        d["stage"] = stage
    return d


# ============================================================ artifact negatives

def signed_variant(signer, payload, protected=P.PROTECTED, unprot=b"\xa0", tag_head=b"\xd2",
                   array_head=b"\x84", payload_item=None, sig_override=None, sig_input_protected=None,
                   protected_item=None, sig_item=None, trailer=b""):
    """Build a COSE_Sign1 variant where the signature is valid over the *transmitted* protected and payload
    bytes unless overridden."""
    sp = protected if sig_input_protected is None else sig_input_protected
    ss = P.sig_structure(sp, payload)
    sig = signer.sign(ss) if sig_override is None else sig_override
    pi = enc(protected) if protected_item is None else protected_item
    pl = enc(payload) if payload_item is None else payload_item
    si = enc(sig) if sig_item is None else sig_item
    return P.assemble_sign1(pi, unprot, pl, si, array_head, tag_head) + trailer


def inv_payload_raw(items: list[bytes], head=None) -> bytes:
    return cbor.array_raw(items, head)


def inv_items(inv_id=INV_ID, ctx=CTX, ident=None, profiles=None, domain="arqs-e2ee.invitation", version=1):
    """Encoded items; pass cbor.Raw(...) for deliberately malformed pre-encoded items."""
    ident = A.identity if ident is None else ident
    return [enc(x) for x in (domain, version, inv_id, ctx, ident, [P.PROFILE] if profiles is None else profiles)]


def grind_inv_id(pred, label):
    for n in range(100000):
        iid = seed("ground invitation id %s %d" % (label, n))
        if pred(iid):
            return iid
    raise RuntimeError("grind failed")


def artifact_negatives():
    cases = []
    ST, OP, RX = "B-fresh", "accept-invitation", "B"
    good_payload = INV["payload"]

    def add(cid, desc, data, expected, defects, refs, cddl_valid, sigok=True, signer=A, notes=None):
        cases.append(case(cid, OP, RX, ST, desc, data=data, expected=expected, defects=defects, refs=refs,
                          cddl=cddl_instance(cid, "invitation-artifact", data, cddl_valid),
                          signature_valid=sigok, notes=notes))

    R_STRUCT = ["INVALID_ARTIFACT"]
    # --- COSE layer
    add("inv-cose-alg-eddsa-minus8", "protected header {1: -8} (polymorphic EdDSA), validly signed over it",
        signed_variant(A, good_payload, protected=bytes.fromhex("a10127")), rej("structure", ["INVALID_ARTIFACT", "UNSUPPORTED_ALGORITHM"]),
        ["alg -8"], ["s3", "s4.2"], False)
    add("inv-cose-protected-empty-bstr", "protected = h'' (COSE-legal empty header)", signed_variant(A, good_payload, protected=b""),
        rej("structure", R_STRUCT), ["protected header"], ["s4.2"], False)
    add("inv-cose-protected-empty-map", "protected = h'a0'", signed_variant(A, good_payload, protected=b"\xa0"),
        rej("structure", R_STRUCT), ["protected header"], ["s4.2"], False)
    add("inv-cose-protected-extra-kid", "protected {1:-19, 4:h'6b6964'} (extra protected header)",
        signed_variant(A, good_payload, protected=enc({1: -19, 4: b"kid"})), rej("structure", R_STRUCT),
        ["extra protected header"], ["s4.2"], False)
    add("inv-cose-protected-duplicate-alg", "protected a2 01 32 01 32 (duplicate key)",
        signed_variant(A, good_payload, protected=bytes.fromhex("a201320132")), rej("structure", R_STRUCT),
        ["duplicate map key"], ["s4.1", "s4.2"], False)
    add("inv-cose-protected-alg-noncanonical", "protected a1 01 38 12 (-19 with non-shortest argument)",
        signed_variant(A, good_payload, protected=bytes.fromhex("a1013812")), rej("structure", R_STRUCT),
        ["noncanonical int"], ["s4.1"], False)
    add("inv-cose-protected-map-noncanonical-len", "protected b9 00 01 01 32 (map length non-shortest)",
        signed_variant(A, good_payload, protected=bytes.fromhex("b900010132")), rej("structure", R_STRUCT),
        ["noncanonical length"], ["s4.1"], False)
    add("inv-cose-protected-bstr-len-noncanonical", "protected bstr head 58 03 instead of 43",
        signed_variant(A, good_payload, protected_item=bytes.fromhex("5803a10132")), rej("structure", R_STRUCT),
        ["noncanonical length"], ["s4.1"], True)
    add("inv-cose-unprotected-kid", "unprotected {4: h'00'}", signed_variant(A, good_payload, unprot=enc({4: b"\x00"})),
        rej("structure", R_STRUCT), ["unprotected header"], ["s4.2"], False)
    add("inv-cose-unprotected-alg", "unprotected {1: -19}", signed_variant(A, good_payload, unprot=enc({1: -19})),
        rej("structure", R_STRUCT), ["unprotected header"], ["s4.2"], False)
    add("inv-cose-unprotected-noncanonical-empty", "unprotected empty map encoded b8 00",
        signed_variant(A, good_payload, unprot=b"\xb8\x00"), rej("structure", R_STRUCT), ["noncanonical length"], ["s4.1"], True)
    add("inv-cose-unprotected-indefinite-empty", "unprotected empty map encoded bf ff (indefinite)",
        signed_variant(A, good_payload, unprot=b"\xbf\xff"), rej("structure", R_STRUCT), ["indefinite length"], ["s4.1"], True)
    add("inv-cose-untagged", "COSE_Sign1 array without tag 18", signed_variant(A, good_payload, tag_head=b""),
        rej("structure", R_STRUCT), ["untagged"], ["s4.2"], False)
    add("inv-cose-tag-98", "wrapped in tag 98 (COSE_Sign) instead of 18", signed_variant(A, good_payload, tag_head=b"\xd8\x62"),
        rej("structure", R_STRUCT), ["wrong tag"], ["s4.2"], False)
    add("inv-cose-tag-17", "wrapped in tag 17 (COSE_Mac0)", signed_variant(A, good_payload, tag_head=b"\xd1"),
        rej("structure", R_STRUCT), ["wrong tag"], ["s4.2"], False)
    add("inv-cose-tag-18-noncanonical", "tag 18 encoded d8 12 (non-shortest)", signed_variant(A, good_payload, tag_head=b"\xd8\x12"),
        rej("structure", R_STRUCT), ["noncanonical tag"], ["s4.1"], True)
    add("inv-cose-double-tag", "tag 18 applied twice (d2 d2 84 ...)", signed_variant(A, good_payload, tag_head=b"\xd2\xd2"),
        rej("structure", R_STRUCT), ["extra tag"], ["s4.1"], False)
    add("inv-cose-tag-55799-prefix", "self-describe tag 55799 before tag 18", signed_variant(A, good_payload, tag_head=b"\xd9\xd9\xf7\xd2"),
        rej("structure", R_STRUCT), ["extra tag"], ["s4.1"], False)
    add("inv-cose-detached-payload", "payload = nil (detached); signature valid over the real payload",
        signed_variant(A, good_payload, payload_item=b"\xf6"), rej("structure", R_STRUCT), ["detached payload"], ["s4.2"], False)
    add("inv-cose-array-5", "COSE array with a fifth element", signed_variant(A, good_payload, array_head=b"\x85", trailer=b"\xa0"),
        rej("structure", R_STRUCT), ["wrong array length"], ["s4.2"], False)
    add("inv-cose-array-3", "COSE array without signature element",
        b"\xd2\x83" + enc(P.PROTECTED) + b"\xa0" + enc(good_payload), rej("structure", R_STRUCT), ["wrong array length"], ["s4.2"], False,
        sigok=None)
    add("inv-cose-array-head-noncanonical", "COSE array head 98 04", signed_variant(A, good_payload, array_head=b"\x98\x04"),
        rej("structure", R_STRUCT), ["noncanonical length"], ["s4.1"], True)
    body = enc(P.PROTECTED) + b"\xa0" + enc(good_payload) + enc(INV["signature"])
    add("inv-cose-indefinite-array", "COSE array with indefinite length (9f ... ff)", b"\xd2\x9f" + body + b"\xff",
        rej("structure", R_STRUCT), ["indefinite length"], ["s4.1"], True)
    add("inv-cose-payload-len-noncanonical", "payload bstr length encoded with 4-byte argument",
        signed_variant(A, good_payload, payload_item=cbor.bstr_raw(good_payload, 26)), rej("structure", R_STRUCT),
        ["noncanonical length"], ["s4.1"], True)
    add("inv-cose-payload-indefinite-bstr", "payload as indefinite-length byte string of two chunks",
        signed_variant(A, good_payload, payload_item=cbor.indefinite_bstr([good_payload[:10], good_payload[10:]])),
        rej("structure", R_STRUCT), ["indefinite length"], ["s4.1"], True,
        notes="CDDL `.cbor` applies to the concatenated bytes; a generic validator may accept it.")
    add("inv-cose-signature-len-noncanonical", "signature bstr head 59 00 40",
        signed_variant(A, good_payload, sig_item=b"\x59\x00\x40" + INV["signature"]), rej("structure", R_STRUCT),
        ["noncanonical length"], ["s4.1"], True)
    add("inv-cose-signature-63", "63-byte signature", signed_variant(A, good_payload, sig_item=enc(INV["signature"][:63])),
        rej("structure", R_STRUCT), ["wrong size"], ["s4.2"], False, sigok=False)
    add("inv-cose-signature-65", "65-byte signature", signed_variant(A, good_payload, sig_item=enc(INV["signature"] + b"\x00")),
        rej("structure", R_STRUCT), ["wrong size"], ["s4.2"], False, sigok=False)
    add("inv-cose-trailing-byte", "valid artifact followed by one 00 byte", INV["bytes"] + b"\x00",
        rej("structure", R_STRUCT), ["trailing bytes"], ["s4.1"], False,
        notes="Not a single CBOR item; generic CDDL tools reject or ignore trailing data inconsistently.")
    add("inv-cose-concatenated-copy", "two copies of the valid artifact back to back", INV["bytes"] * 2,
        rej("structure", R_STRUCT), ["trailing bytes"], ["s4.1"], False)
    # --- signature layer
    a_scalar, _ = oe.secret_expand(A.ed_seed)
    ssv = INV["sig_structure"]
    S = int.from_bytes(INV["signature"][32:], "little")
    add("inv-sig-S-plus-L", "signature S replaced by S+L (malleability)",
        signed_variant(A, good_payload, sig_override=INV["signature"][:32] + (S + oe.L).to_bytes(32, "little")),
        rej("crypto", ["INVALID_SIGNATURE"]), ["S+L"], ["s5.1"], True, sigok=False)
    ident_enc = oe.compress(oe.IDENT)
    add("inv-sig-small-order-R-identity", "R = identity (01 00..00), S = k*a: cofactorless equation holds for a lax verifier",
        signed_variant(A, good_payload, sig_override=oe.sign_with_scalar(a_scalar, A.ed_pub, 0, ssv, R_bytes=ident_enc)),
        rej("crypto", ["INVALID_SIGNATURE"]), ["small-order R"], ["s5.1"], True, sigok=False)
    nonc_ident = (p + 1).to_bytes(32, "little")
    add("inv-sig-noncanonical-R-identity", "R = y=p+1 encoding of the identity, S = k*a (lax verifiers accept)",
        signed_variant(A, good_payload, sig_override=oe.sign_with_scalar(a_scalar, A.ed_pub, 0, ssv, R_bytes=nonc_ident)),
        rej("crypto", ["INVALID_SIGNATURE"]), ["noncanonical R", "small-order R"], ["s5.1"], True, sigok=False)
    add("inv-sig-wrong-signer", "embedded identity A, but signed by unrelated key M", signed_variant(M, good_payload),
        rej("crypto", ["INVALID_SIGNATURE"]), ["wrong key"], ["s6.1"], True, sigok=False)
    flipped = bytearray(INV["signature"])
    flipped[10] ^= 1
    add("inv-sig-bitflip", "one bit flipped in R", signed_variant(A, good_payload, sig_override=bytes(flipped)),
        rej("crypto", ["INVALID_SIGNATURE"]), ["bad signature"], ["s5.1"], True, sigok=False)
    add("inv-sig-over-other-protected", "signature computed over Sig_structure with protected a10127, transmitted with a10132",
        signed_variant(A, good_payload, sig_input_protected=bytes.fromhex("a10127")), rej("crypto", ["INVALID_SIGNATURE"]),
        ["wrong Sig_structure"], ["s4.2"], True, sigok=False)
    add("inv-sig-over-payload-only", "signature over the raw payload bytes instead of Sig_structure",
        signed_variant(A, good_payload, sig_override=A.sign(good_payload)), rej("crypto", ["INVALID_SIGNATURE"]),
        ["wrong Sig_structure"], ["s4.2"], True, sigok=False)
    add("inv-sig-with-external-aad", "Sig_structure with external_aad = h'00' (not empty)",
        signed_variant(A, good_payload, sig_override=A.sign(enc(["Signature1", P.PROTECTED, b"\x00", good_payload]))),
        rej("crypto", ["INVALID_SIGNATURE"]), ["wrong Sig_structure"], ["s4.2"], True, sigok=False)

    # --- identity key defects (signed over the transmitted bytes by the matching key when possible)
    def inv_with_ident(ident_list, signer=A, inv_id=INV_ID, sig_fn=None):
        pl = enc(["arqs-e2ee.invitation", 1, inv_id, CTX, ident_list, [P.PROFILE]])
        if sig_fn is not None:
            ss = P.sig_structure(P.PROTECTED, pl)
            return signed_variant(signer, pl, sig_override=sig_fn(ss))
        return signed_variant(signer, pl)

    small = oe.small_order_points()
    T8 = next(Pt for Pt in small if not oe.is_identity(oe.point_mul(4, Pt)))
    T8_enc = oe.compress(T8)
    r0 = int.from_bytes(oe.sha512(seed("artifact nonce r0")), "little") % oe.L
    R0 = oe.compress(oe.point_mul(r0, oe.B))

    def k_of(ident_list, iid, Ab):
        pl = enc(["arqs-e2ee.invitation", 1, iid, CTX, ident_list, [P.PROFILE]])
        return oe.challenge(R0, Ab, P.sig_structure(P.PROTECTED, pl))

    # small-order A (order 8), S = r, [k]A = O  -> lax cofactorless verifiers accept
    il = [1, A.x_pub, T8_enc]
    iid = grind_inv_id(lambda i: oe.is_identity(oe.point_mul(k_of(il, i, T8_enc), T8)), "smallA")
    add("inv-id-ed25519-small-order", "initiator Ed25519 key is an order-8 point; R=[r]B, S=r, invitation id ground so [k]A=O",
        inv_with_ident(il, inv_id=iid, sig_fn=lambda ss: R0 + r0.to_bytes(32, "little")),
        rej("identity", ["INVALID_ARTIFACT", "INVALID_KEY"]), ["small-order A"], ["s5.1"], True, sigok=False,
        notes="Signature satisfies the cofactorless equation; rejection must come from the small-order A rule.")
    il = [1, A.x_pub, ident_enc]
    add("inv-id-ed25519-identity-point", "initiator Ed25519 key = identity point; S = r",
        inv_with_ident(il, sig_fn=lambda ss: R0 + r0.to_bytes(32, "little")), rej("identity", ["INVALID_ARTIFACT", "INVALID_KEY"]),
        ["small-order A"], ["s5.1"], True, sigok=False)
    nonc_id_sign = (1 | (1 << 255)).to_bytes(32, "little")
    il = [1, A.x_pub, nonc_id_sign]
    add("inv-id-ed25519-sign-bit-x-zero", "initiator Ed25519 key = identity with sign bit set (x = 0); S = r",
        inv_with_ident(il, sig_fn=lambda ss: R0 + r0.to_bytes(32, "little")), rej("identity", ["INVALID_ARTIFACT", "INVALID_KEY"]),
        ["noncanonical A", "small-order A"], ["s5.1"], True, sigok=False)
    # mixed-order A: valid under the cofactorless equation -> must be ACCEPTED (edge-valid)
    A_mixed = oe.compress(oe.point_add(oe.point_mul(a_scalar, oe.B), T8))
    il = [1, A.x_pub, A_mixed]
    iid = grind_inv_id(lambda i: oe.is_identity(oe.point_mul(k_of(il, i, A_mixed), T8)), "mixedA-ok")
    mixed_ok = inv_with_ident(il, inv_id=iid, sig_fn=lambda ss: oe.sign_with_scalar(a_scalar, A_mixed, r0, ss, R_bytes=R0))
    cases.append(case("inv-edge-mixed-order-A-valid", OP, RX, ST,
                      "EDGE-VALID: initiator Ed25519 key is mixed-order ([a]B + T8), signature satisfies the cofactorless "
                      "equation. V1 s5.1 does not exclude mixed-order keys, so structure/signature checks MUST pass.",
                      data=mixed_ok, expected={"result": "accept", "stage": "identity", "category_hint": [],
                                               "notes": "accept means: inspect succeeds and acceptance with --approve of its identity ID proceeds"},
                      defects=["mixed-order A"], refs=["s5.1"], cddl=cddl_instance("inv-edge-mixed-order-A-valid", "invitation-artifact", mixed_ok, True),
                      signature_valid=True))
    iid = grind_inv_id(lambda i: not oe.is_identity(oe.point_mul(k_of(il, i, A_mixed), T8)), "mixedA-bad")
    add("inv-id-ed25519-mixed-order-cofactored-only", "mixed-order initiator key; only the cofactored equation holds",
        inv_with_ident(il, inv_id=iid, sig_fn=lambda ss: oe.sign_with_scalar(a_scalar, A_mixed, r0, ss, R_bytes=R0)),
        rej("crypto", ["INVALID_SIGNATURE"]), ["cofactored-only signature"], ["s5.1"], True, sigok=False)
    for name, u in (("u0", (0).to_bytes(32, "little")), ("order8", (325606250916557431795983626356110631294008115727848805560023387167927233504).to_bytes(32, "little")),
                    ("p-minus-1", (p - 1).to_bytes(32, "little")), ("noncanonical-p", p.to_bytes(32, "little"))):
        add("inv-id-x25519-low-order-%s" % name, "initiator X25519 key is low-order (%s), correctly signed" % name,
            inv_with_ident([1, u, A.ed_pub]), rej("identity", ["INVALID_ARTIFACT", "INVALID_KEY"]), ["low-order X25519"], ["s5.1"], True)
    xb = bytearray(A.x_pub)
    xb[31] |= 0x80
    add("inv-id-x25519-bit255", "initiator X25519 key with bit 255 set, correctly signed", inv_with_ident([1, bytes(xb), A.ed_pub]),
        rej("identity", ["INVALID_ARTIFACT", "INVALID_KEY"]), ["noncanonical X25519"], ["s5.1"], True)
    add("inv-id-x25519-u-plus-p", "initiator X25519 key u = 9 + p (noncanonical base point)", inv_with_ident([1, (p + 9).to_bytes(32, "little"), A.ed_pub]),
        rej("identity", ["INVALID_ARTIFACT", "INVALID_KEY"]), ["noncanonical X25519"], ["s5.1"], True)
    add("inv-id-x25519-equals-receiver", "initiator identity uses B's own X25519 public key (signed by A)",
        inv_with_ident([1, B.x_pub, A.ed_pub]), rej("pairing", ["PAIRING_CONFLICT"], rejected_by=["accept-invitation"]),
        ["local key reuse"], ["s6.1", "s6.4"], True, notes="Inspection alone may succeed; acceptance must reject.")
    add("inv-id-ed25519-equals-receiver", "initiator identity uses B's own Ed25519 key (and is signed by it)",
        inv_with_ident([1, A.x_pub, B.ed_pub], signer=B), rej("pairing", ["PAIRING_CONFLICT"], rejected_by=["accept-invitation"]),
        ["local key reuse"], ["s6.1", "s6.4"], True, signer=B)
    add("inv-self-pairing", "B receives its own (valid) invitation", BINV["bytes"],
        rej("pairing", ["PAIRING_CONFLICT"], rejected_by=["accept-invitation"]), ["self-pairing"], ["s6.1"], True, signer=B)
    add("inv-id-version-2", "identity array [2, x, ed]", inv_with_ident([2, A.x_pub, A.ed_pub]),
        rej("structure", ["UNSUPPORTED_VERSION", "INVALID_ARTIFACT"]), ["wrong version"], ["s5.1"], False)
    add("inv-id-array-4", "identity array with 4 elements", inv_with_ident([1, A.x_pub, A.ed_pub, b""]),
        rej("structure", R_STRUCT), ["wrong array length"], ["s5.1"], False)
    add("inv-id-x25519-31-bytes", "31-byte X25519 key", inv_with_ident([1, A.x_pub[:31], A.ed_pub]),
        rej("structure", R_STRUCT), ["wrong size"], ["s5.1"], False)
    add("inv-id-ed25519-33-bytes", "33-byte Ed25519 key", inv_with_ident([1, A.x_pub, A.ed_pub + b"\x00"]),
        rej("structure", R_STRUCT), ["wrong size"], ["s5.1"], False)
    add("inv-id-keys-swapped", "identity [1, ed25519, x25519] (keys swapped; signed by A)", inv_with_ident([1, A.ed_pub, A.x_pub]),
        rej("crypto", ["INVALID_SIGNATURE", "INVALID_KEY"]), ["wrong key"], ["s5.1"], True, sigok=False,
        notes="Embedded 'Ed25519' key is A's X25519 bytes; signature by A cannot verify under it.")

    # --- payload structure (signed by A over the exact transmitted payload bytes)
    def pv(cid, desc, payload_bytes, expected, defects, refs, cddl_valid, notes=None):
        add(cid, desc, signed_variant(A, payload_bytes), expected, defects, refs, cddl_valid, notes=notes)

    pv("inv-p-domain-response", "domain literal 'arqs-e2ee.response'", inv_payload_raw(inv_items(domain="arqs-e2ee.response")),
       rej("structure", R_STRUCT), ["wrong domain"], ["s6.1"], False)
    pv("inv-p-domain-case", "domain literal 'ARQS-e2ee.invitation'", inv_payload_raw(inv_items(domain="ARQS-e2ee.invitation")),
       rej("structure", R_STRUCT), ["wrong domain"], ["s6.1"], False)
    pv("inv-p-domain-bstr", "domain literal as byte string", inv_payload_raw(inv_items(domain=b"arqs-e2ee.invitation")),
       rej("structure", R_STRUCT), ["wrong type"], ["s4.1"], False)
    pv("inv-p-version-2", "artifact version 2", inv_payload_raw(inv_items(version=2)),
       rej("structure", ["UNSUPPORTED_VERSION"]), ["wrong version"], ["s6.1", "s13"], False)
    pv("inv-p-version-0", "artifact version 0", inv_payload_raw(inv_items(version=0)), rej("structure", ["UNSUPPORTED_VERSION"]),
       ["wrong version"], ["s6.1"], False)
    pv("inv-p-version-noncanonical", "version 1 encoded 18 01", inv_payload_raw(inv_items(version=Raw(b"\x18\x01"))),
       rej("structure", R_STRUCT), ["noncanonical int"], ["s4.1"], True)
    pv("inv-p-version-float", "version 1.0 as half-precision float", inv_payload_raw(inv_items(version=Raw(cbor.float16_one()))),
       rej("structure", R_STRUCT), ["float"], ["s4.1"], False)
    pv("inv-p-version-bignum", "version 1 as tag-2 bignum", inv_payload_raw(inv_items(version=Raw(b"\xc2\x41\x01"))),
       rej("structure", R_STRUCT), ["tag"], ["s4.1"], False)
    pv("inv-p-version-negative", "version -1", inv_payload_raw(inv_items(version=-1)), rej("structure", ["UNSUPPORTED_VERSION"]),
       ["wrong version"], ["s6.1"], False)
    pv("inv-p-array-5", "invitation array missing supported_profiles", inv_payload_raw(inv_items()[:5]),
       rej("structure", R_STRUCT), ["wrong array length"], ["s4.1"], False)
    pv("inv-p-array-7", "invitation array with an extra element", inv_payload_raw(inv_items() + [enc(0)]),
       rej("structure", R_STRUCT), ["wrong array length"], ["s4.1"], False)
    pv("inv-p-array-head-noncanonical", "invitation array head 98 06", inv_payload_raw(inv_items(), b"\x98\x06"),
       rej("structure", R_STRUCT), ["noncanonical length"], ["s4.1"], True)
    pv("inv-p-indefinite-array", "invitation as indefinite array", cbor.indefinite_array(inv_items()),
       rej("structure", R_STRUCT), ["indefinite length"], ["s4.1"], True)
    pv("inv-p-invitation-id-31", "31-byte invitation id", inv_payload_raw(inv_items(inv_id=INV_ID[:31])),
       rej("structure", R_STRUCT), ["wrong size"], ["s5.2"], False)
    pv("inv-p-invitation-id-33", "33-byte invitation id", inv_payload_raw(inv_items(inv_id=INV_ID + b"\x00")),
       rej("structure", R_STRUCT), ["wrong size"], ["s5.2"], False)
    pv("inv-p-invitation-id-len-noncanonical", "invitation id bstr head 59 00 20", inv_payload_raw(inv_items(inv_id=Raw(b"\x59\x00\x20" + INV_ID))),
       rej("structure", R_STRUCT), ["noncanonical length"], ["s4.1"], True)
    pv("inv-p-invitation-id-indefinite", "invitation id as indefinite bstr of two 16-byte chunks",
       inv_payload_raw(inv_items(inv_id=Raw(cbor.indefinite_bstr([INV_ID[:16], INV_ID[16:]])))), rej("structure", R_STRUCT),
       ["indefinite length"], ["s4.1"], True)
    pv("inv-p-invitation-id-tstr", "invitation id as 64-char hex text", inv_payload_raw(inv_items(inv_id=INV_ID.hex())),
       rej("structure", R_STRUCT), ["wrong type"], ["s5.2"], False)
    for cid, ctxb, desc, cddl_ok in (
            ("inv-p-ctx-invalid-utf8", cbor.tstr_bytes(b"org.\xff\xfe"), "context text string with invalid UTF-8", False),
            ("inv-p-ctx-empty", enc(""), "empty context", False),
            ("inv-p-ctx-leading-dot", enc(".org.arqs"), "context starting with '.'", False),
            ("inv-p-ctx-leading-dash", enc("-org"), "context starting with '-'", False),
            ("inv-p-ctx-space", enc("org arqs"), "context containing a space", False),
            ("inv-p-ctx-non-ascii", enc("org.arqé"), "context with non-ASCII (valid UTF-8) letter", False),
            ("inv-p-ctx-129", enc("a" * 129), "129-byte context", False),
            ("inv-p-ctx-trailing-newline", enc(CTX + "\n"), "context with trailing LF (tests regex end anchoring)", False),
            ("inv-p-ctx-trailing-nul", enc(CTX + "\x00"), "context with trailing NUL", False),
            ("inv-p-ctx-slash", enc("org/arqs"), "context containing '/'", False),
            ("inv-p-ctx-len-noncanonical", b"\x79\x00" + bytes([len(CTX)]) + CTX.encode(), "context text head 79 00 xx (non-shortest length)", True),
            ("inv-p-ctx-indefinite", cbor.indefinite_tstr([CTX[:5].encode(), CTX[5:].encode()]), "context as indefinite text string", True),
            ("inv-p-ctx-bstr", enc(CTX.encode()), "context as byte string", False)):
        pv(cid, desc, inv_payload_raw(inv_items(ctx=Raw(ctxb))), rej("structure", R_STRUCT + ["CONTEXT_MISMATCH"]), ["context"], ["s4.1"], cddl_ok)
    pv("inv-p-ctx-mismatch", "well-formed context different from B's", inv_payload_raw(inv_items(ctx="org.arqs.e2ee.other")),
       rej("context", ["CONTEXT_MISMATCH"], rejected_by=["accept-invitation"]), ["context mismatch"], ["s4.1", "s6.1"], True)
    pv("inv-p-ctx-case-mismatch", "context differing only in letter case", inv_payload_raw(inv_items(ctx=CTX.upper())),
       rej("context", ["CONTEXT_MISMATCH"], rejected_by=["accept-invitation"]), ["context mismatch"], ["s4.1"], True)
    pv("inv-p-ctx-prefix-mismatch", "context that is a strict prefix of B's", inv_payload_raw(inv_items(ctx=CTX[:-1])),
       rej("context", ["CONTEXT_MISMATCH"], rejected_by=["accept-invitation"]), ["context mismatch"], ["s4.1"], True)
    for cid, prof, desc, cddl_ok in (
            ("inv-p-profiles-empty", enc([]), "supported_profiles = []", False),
            ("inv-p-profiles-two-same", enc([P.PROFILE, P.PROFILE]), "supported_profiles with the V1 profile twice", False),
            ("inv-p-profiles-two-distinct", enc([P.PROFILE, "hpke-ed25519.v2"]), "supported_profiles with an extra unknown profile", False),
            ("inv-p-profiles-unknown", enc(["hpke-x448.v9"]), "single unknown profile", False),
            ("inv-p-profiles-case", enc(["HPKE-ED25519.V1"]), "profile with different case", False),
            ("inv-p-profiles-bare-string", enc(P.PROFILE), "profile as bare text string, not array", False),
            ("inv-p-profiles-bstr", enc([P.PROFILE.encode()]), "profile as byte string", False)):
        pv(cid, desc, inv_payload_raw(inv_items(profiles=Raw(prof))), rej("structure", ["UNSUPPORTED_PROFILE", "INVALID_ARTIFACT"]),
           ["profile list"], ["s6.1", "s10"], cddl_ok)
    pv("inv-p-payload-trailing-byte", "embedded payload bstr holds the invitation followed by 00", good_payload + b"\x00",
       rej("structure", R_STRUCT), ["trailing bytes"], ["s4.1", "AppA"], False)
    pv("inv-p-payload-tag24", "payload wrapped in tag 24 (encoded CBOR data item)", enc(Tag(24, good_payload)),
       rej("structure", R_STRUCT), ["tag"], ["s4.1"], False)
    pv("inv-p-payload-response-shape", "payload is a (validly signed) response object, not an invitation", RESP["payload"],
       rej("structure", R_STRUCT), ["wrong object type"], ["s6.1"], False)
    big = signed_variant(A, inv_payload_raw(inv_items(inv_id=b"\x00" * 3700)))
    add("inv-oversize-structurally-invalid", "signed artifact > 4096 bytes (3700-byte invitation id)", big,
        rej("size", ["INVALID_ARTIFACT", "PAYLOAD_TOO_LARGE"]), ["oversize"], ["s10"], False,
        notes="len=%d; must be rejected by the decoded-size bound or by structure; never allocated unbounded." % len(big))
    return cases


# ============================================================ response negatives

def response_negatives():
    cases = []
    ST, OP, RX = "A-pending", "complete-pairing", "A"
    ih = H(INV["bytes"])

    def resp_items(inv_id=INV_ID, inv_hash=ih, ctx=CTX, ident=None, profile=P.PROFILE, domain="arqs-e2ee.response", version=1):
        ident = B.identity if ident is None else ident
        return [enc(domain), enc(version), enc(inv_id), enc(inv_hash), enc(ctx), enc(ident),
                enc(profile) if not isinstance(profile, bytes) else profile]

    def add(cid, desc, data, expected, defects, refs, cddl_valid, sigok=True, notes=None):
        cases.append(case(cid, OP, RX, ST, desc, data=data, expected=expected, defects=defects, refs=refs,
                          cddl=cddl_instance(cid, "response-artifact", data, cddl_valid), signature_valid=sigok, notes=notes))

    def rv(cid, desc, items, expected, defects, refs, cddl_valid, signer=B, notes=None, head=None):
        add(cid, desc, signed_variant(signer, cbor.array_raw(items, head)), expected, defects, refs, cddl_valid, notes=notes)

    BIND = ["PAIRING_CONFLICT", "INVALID_ARTIFACT"]
    rv("resp-wrong-invitation-hash", "invitation_hash of an unrelated value", resp_items(inv_hash=seed("unrelated hash")),
       rej("pairing", BIND, rejected_by=["complete-pairing"]), ["transcript"], ["s6.2"], True)
    rv("resp-wrong-invitation-id", "invitation_id of no pending invitation", resp_items(inv_id=seed("unrelated id")),
       rej("pairing", BIND + ["UNKNOWN_PEER"], rejected_by=["complete-pairing"]), ["transcript"], ["s6.2"], True)
    text_hash = H(P.artifact_text(INV["bytes"]).encode())
    rv("resp-hash-of-text", "invitation_hash = H(artifact text) instead of H(signed bytes)", resp_items(inv_hash=text_hash),
       rej("pairing", BIND, rejected_by=["complete-pairing"]), ["transcript", "hash input"], ["s6.2", "AppB"], True)
    rv("resp-hash-of-payload", "invitation_hash = H(embedded payload) instead of H(full tagged COSE_Sign1)",
       resp_items(inv_hash=H(INV["payload"])), rej("pairing", BIND, rejected_by=["complete-pairing"]), ["transcript", "hash input"], ["AppB"], True)
    rv("resp-hash-of-untagged", "invitation_hash = H(COSE_Sign1 without the d2 tag byte)", resp_items(inv_hash=H(INV["bytes"][1:])),
       rej("pairing", BIND, rejected_by=["complete-pairing"]), ["transcript", "hash input"], ["AppB"], True)
    rv("resp-profile-unknown", "selected_profile 'hpke-ed25519.v2'", resp_items(profile="hpke-ed25519.v2"),
       rej("structure", ["UNSUPPORTED_PROFILE"]), ["profile"], ["s6.2"], False)
    rv("resp-profile-array", "selected_profile as one-element array", resp_items(profile=enc([P.PROFILE])),
       rej("structure", ["UNSUPPORTED_PROFILE", "INVALID_ARTIFACT"]), ["profile"], ["s6.2"], False)
    rv("resp-ctx-mismatch", "response context differs from A's", resp_items(ctx="org.arqs.e2ee.other"),
       rej("context", ["CONTEXT_MISMATCH"], rejected_by=["complete-pairing"]), ["context mismatch"], ["s6.2"], True)
    rv("resp-domain-invitation", "domain literal 'arqs-e2ee.invitation'", resp_items(domain="arqs-e2ee.invitation"),
       rej("structure", ["INVALID_ARTIFACT"]), ["wrong domain"], ["s6.2"], False)
    rv("resp-version-2", "artifact version 2", resp_items(version=2), rej("structure", ["UNSUPPORTED_VERSION"]), ["wrong version"], ["s6.2"], False)
    rv("resp-array-6", "response array missing selected_profile", resp_items()[:6], rej("structure", ["INVALID_ARTIFACT"]),
       ["wrong array length"], ["s6.2"], False)
    rv("resp-array-8", "response array with an extra element", resp_items() + [enc(b"")], rej("structure", ["INVALID_ARTIFACT"]),
       ["wrong array length"], ["s6.2"], False)
    rv("resp-array-head-noncanonical", "response array head 98 07", resp_items(), rej("structure", ["INVALID_ARTIFACT"]),
       ["noncanonical length"], ["s4.1"], True, head=b"\x98\x07")
    rv("resp-self-pairing", "response carrying A's own identity, signed by A, correctly bound", resp_items(ident=A.identity),
       rej("pairing", ["PAIRING_CONFLICT"], rejected_by=["complete-pairing"]), ["self-pairing"], ["s6.2", "s6.4"], True, signer=A)
    rv("resp-reuses-initiator-x25519", "responder identity [1, A.x25519, B.ed25519] (signed by B)", resp_items(ident=[1, A.x_pub, B.ed_pub]),
       rej("pairing", ["PAIRING_CONFLICT"], rejected_by=["complete-pairing"]), ["local key reuse"], ["s6.1", "s6.4"], True)
    rv("resp-x25519-low-order", "responder X25519 key u=0", resp_items(ident=[1, b"\x00" * 32, B.ed_pub]),
       rej("identity", ["INVALID_ARTIFACT", "INVALID_KEY"]), ["low-order X25519"], ["s5.1"], True)
    add("resp-wrong-signer", "responder identity B, signed by M", signed_variant(M, RESP["payload"]),
        rej("crypto", ["INVALID_SIGNATURE"]), ["wrong key"], ["s6.2"], True, sigok=False)
    add("resp-alg-minus8", "protected {1:-8}", signed_variant(B, RESP["payload"], protected=bytes.fromhex("a10127")),
        rej("structure", ["INVALID_ARTIFACT"]), ["alg -8"], ["s4.2"], False)
    add("resp-untagged", "response without tag 18", signed_variant(B, RESP["payload"], tag_head=b""),
        rej("structure", ["INVALID_ARTIFACT"]), ["untagged"], ["s4.2"], False)
    S = int.from_bytes(RESP["signature"][32:], "little")
    add("resp-S-plus-L", "response signature S+L", signed_variant(B, RESP["payload"], sig_override=RESP["signature"][:32] + (S + oe.L).to_bytes(32, "little")),
        rej("crypto", ["INVALID_SIGNATURE"]), ["S+L"], ["s5.1"], True, sigok=False)
    add("resp-is-the-invitation", "A receives its own invitation as a response", INV["bytes"],
        rej("structure", ["INVALID_ARTIFACT"]), ["wrong object type"], ["s6.2"], False, sigok=True)
    add("resp-trailing-byte", "valid response followed by 00", RESP["bytes"] + b"\x00", rej("structure", ["INVALID_ARTIFACT"]),
        ["trailing bytes"], ["s4.1"], False)
    return cases


# ============================================================ text negatives

def text_negatives():
    cases = []
    OP, RX, ST = "decode-artifact-text", "B", "B-fresh"
    # choose an artifact whose length is not a multiple of 3 (needed for padding/unused-bit cases)
    cand = [("invitation", INV["bytes"]), ("response", RESP["bytes"]), ("response_2", RESP2["bytes"]),
            ("invitation_2", INV2["bytes"]), ("pending_invitation_B", BINV["bytes"])]
    name, art = next((n, b) for n, b in cand if len(b) % 3 != 0)
    good = P.artifact_text(art)
    b64 = good[6:]

    def add(cid, desc, text, expected, defects, refs, notes=None):
        cases.append(case(cid, OP, RX, ST, desc, text=text, expected=expected, defects=defects, refs=refs, notes=notes))

    R = ["INVALID_ARTIFACT"]
    pad = "=" * ((4 - len(b64) % 4) % 4)
    add("text-padded", "canonical standard padding appended (%r)" % pad, good + pad, rej("text", R), ["padding"], ["s4.3"])
    add("text-extra-padding", "single '=' appended", good + "=", rej("text", R), ["padding"], ["s4.3"])
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    last = alphabet.index(b64[-1])
    unused = 4 if len(art) % 3 == 1 else 2
    nonzero = alphabet[last | 1]
    assert nonzero != b64[-1]
    add("text-noncanonical-unused-bits", "last character has nonzero unused bits (decodes to the same bytes in lax decoders)",
        good[:-1] + nonzero, rej("text", R), ["noncanonical base64"], ["s4.3"],
        notes="%d unused bits; lax decoders return the valid artifact %s" % (unused, name))
    assert any(ch in "-_" for ch in b64)
    std = b64.replace("-", "+").replace("_", "/")
    add("text-standard-alphabet", "standard Base64 alphabet ('+','/') instead of URL-safe", "e2ee1:" + std, rej("text", R), ["alphabet"], ["s4.3"])
    mid = len(b64) // 2
    add("text-internal-space", "space inside the Base64URL body", "e2ee1:" + b64[:mid] + " " + b64[mid:], rej("text", R), ["internal whitespace"], ["s4.3"])
    add("text-internal-newline", "LF inside the Base64URL body (line wrapping)", "e2ee1:" + b64[:mid] + "\n" + b64[mid:], rej("text", R), ["internal whitespace"], ["s4.3"])
    add("text-internal-crlf-76", "CRLF every 76 characters (MIME style)", "e2ee1:" + "\r\n".join(b64[k:k + 76] for k in range(0, len(b64), 76)),
        rej("text", R), ["internal whitespace"], ["s4.3"])
    add("text-space-after-prefix", "space between prefix and body", "e2ee1: " + b64, rej("text", R), ["internal whitespace"], ["s4.3"])
    add("text-prefix-uppercase", "prefix 'E2EE1:'", "E2EE1:" + b64, rej("text", R), ["prefix"], ["s4.3"])
    add("text-prefix-version-2", "prefix 'e2ee2:'", "e2ee2:" + b64, rej("text", ["UNSUPPORTED_VERSION"] + R), ["prefix"], ["s4.3"])
    add("text-no-prefix", "body without prefix", b64, rej("text", R), ["prefix"], ["s4.3"])
    add("text-prefix-only", "prefix with empty body", "e2ee1:", rej("text", R), ["empty"], ["s4.3"])
    add("text-double-prefix", "prefix repeated", "e2ee1:" + good, rej("text", R), ["prefix"], ["s4.3"])
    add("text-invalid-char", "'!' inside the body", "e2ee1:" + b64[:mid] + "!" + b64[mid + 1:], rej("text", R), ["alphabet"], ["s4.3"])
    add("text-nul-inside", "NUL inside the body", "e2ee1:" + b64[:mid] + "\x00" + b64[mid:], rej("text", R), ["alphabet"], ["s4.3"])
    add("text-non-ascii-inside", "U+00E9 inside the body", "e2ee1:" + b64[:mid] + "é" + b64[mid:], rej("text", R), ["alphabet"], ["s4.3"])
    add("text-impossible-length", "body length = 1 mod 4 (one char removed)", good[:len(good) - (len(b64) % 4 - 1)],
        rej("text", R), ["length"], ["s4.3"])
    add("text-truncated", "body truncated by 4 characters (decodes, but CBOR incomplete)", good[:-4], rej("structure", R), ["truncated"], ["s4.3", "s4.1"])
    ws_ok = " \t\r\n" + good + "\r\n"
    cases.append(case("text-exterior-whitespace", OP, RX, ST, "leading/trailing ASCII space, tab, CR, LF around a valid artifact",
                      text=ws_ok, expected={"result": "accept", "if_accept_bytes_hex": hx(art), "category_hint": []},
                      defects=["exterior whitespace"], refs=["s4.3"],
                      notes="Rev 4 s4.3 (SPEC-06b): the library MUST trim exactly ASCII space, tab, CR and LF around the text; "
                            "the decoded artifact must equal the valid %s." % name))
    add("text-exterior-nbsp", "leading U+00A0 (not in the permitted trim set)", " " + good, rej("text", R), ["exterior whitespace"], ["s4.3"])
    add("text-exterior-vertical-tab", "leading VT (0x0B, not in the permitted trim set)", "\x0b" + good, rej("text", R), ["exterior whitespace"], ["s4.3"])
    add("text-exterior-bom", "leading UTF-8 BOM U+FEFF", "﻿" + good, rej("text", R), ["exterior whitespace"], ["s4.3"])
    add("text-exterior-whitespace-257", "257 leading spaces around a short valid artifact (raw length < 5,724)",
        " " * 257 + good, rej("text", R), ["exterior whitespace"], ["s4.3"],
        notes="s4.3: more than 256 bytes of trimmed exterior whitespace is rejected even within the 5,724-byte raw bound "
              "(SPEC-06).")
    add("text-exterior-whitespace-256", "128 leading + 128 trailing ASCII spaces (exactly 256) around a valid artifact",
        " " * 128 + good + " " * 128, {"result": "accept", "if_accept_bytes_hex": hx(art), "category_hint": []},
        ["exterior whitespace"], ["s4.3"],
        notes="Boundary of the 256-byte total: MUST accept (Rev 4 s4.3 MUST trim, SPEC-06b).")
    add("text-raw-over-5724", "valid artifact followed by whitespace so raw length = 5,725 bytes", good + " " * (5725 - len(good)),
        rej("size", R + ["PAYLOAD_TOO_LARGE"]), ["oversize"], ["s4.3"])
    junk4097 = seed("junk 4097", 4097)
    add("text-decoded-4097", "text decoding to 4,097 bytes (5,469 chars incl. prefix)", "e2ee1:" + base64.urlsafe_b64encode(junk4097).decode().rstrip("="),
        rej("size", R + ["PAYLOAD_TOO_LARGE"]), ["oversize"], ["s4.3", "s10"],
        notes="Must be rejected before decoding/parsing (text > 5,468 chars).")
    junk4096 = seed("junk 4096", 4096)
    t4096 = "e2ee1:" + base64.urlsafe_b64encode(junk4096).decode().rstrip("=")
    assert len(t4096) == 5468
    add("text-decoded-4096-junk", "maximum-length text (5,468 chars) decoding to 4,096 bytes of non-CBOR junk", t4096,
        rej("structure", R), ["max length"], ["s4.3", "s10"], notes="Size checks pass; rejection is structural.")
    add("text-empty", "empty string", "", rej("text", R), ["empty"], ["s4.3"])
    return cases, {"artifact": name, "text": good}


# ============================================================ envelope negatives

def seal_raw(recipient_pub_x: bytes, header_obj, plaintext: bytes, label: str, info=None, aad=b"") -> tuple[bytes, dict]:
    info = P.hpke_info(header_obj) if info is None else info
    h = P.hpke_seal(recipient_pub_x, info, plaintext, seed("hpke ikmE neg " + label), aad=aad)
    return h["enc"] + h["ct"], h


def env_bytes(header_obj, enc_ct: bytes) -> bytes:
    return enc([header_obj, enc_ct])


def inner_signed(signer, items_or_payload, protected=P.PROTECTED, **kw):
    pl = items_or_payload if isinstance(items_or_payload, bytes) else enc(items_or_payload)
    return signed_variant(signer, pl, protected=protected, **kw)


def msg_items(sender=A, recipient=B, rel=REL, msg_id=None, payload=b"neg", ctx=CTX, profile=P.PROFILE,
              domain="arqs-e2ee.message", version=1, sender_id=None, recipient_id=None):
    return [domain, version, profile, ctx, rel,
            sender.identity_id if sender_id is None else sender_id,
            recipient.identity_id if recipient_id is None else recipient_id,
            seed("neg message id", 16) if msg_id is None else msg_id, payload]


def envelope_negatives():
    cases = []
    OP = "open-envelope"
    hdrB = P.outer_header(B.identity_id)
    m1pt = M1["signed"]["bytes"]
    m1ec = M1["hpke"]["enc"] + M1["hpke"]["ct"]

    def add(cid, desc, data, exp, defects, refs, cddl_valid=None, receiver="B", state="paired", plaintext=None,
            sigok=None, limits=None, notes=None, inner_cddl=None):
        cd = cddl_instance(cid, "envelope", data, cddl_valid) if cddl_valid is not None else None
        c = case(cid, OP, receiver, state, desc, data=data, expected=exp, defects=defects, refs=refs, cddl=cd,
                 signature_valid=sigok, plaintext=plaintext, limits=limits, notes=notes)
        if inner_cddl is not None and plaintext is not None:
            c["cddl_plaintext"] = cddl_instance(cid + "--plaintext", "signed-message", plaintext, inner_cddl)
        cases.append(c)

    PR = "PERMANENT_REJECT"

    def sealB(cid, signed_pt, header=hdrB, info=None, aad=b"", to=B):
        ec, _ = seal_raw(to.x_pub, header, signed_pt, cid, info=info, aad=aad)
        return env_bytes(header, ec)

    # ---------- positive references
    for m, cid in ((M1, "env-valid-m1"), (M3, "env-valid-m3-empty-payload")):
        add(cid, "valid envelope from the valid set (%s)" % m["label"], m["envelope"], outcome("ACCEPTED"), [], ["s8"], True,
            plaintext=m["signed"]["bytes"], sigok=True, inner_cddl=True)
    add("env-valid-m2-to-A", "valid envelope B->A", M2["envelope"], outcome("ACCEPTED"), [], ["s8"], True, receiver="A",
        plaintext=M2["signed"]["bytes"], sigok=True, inner_cddl=True)

    # ---------- outer structure
    for cid, hdr, desc, cats, cddl_ok in (
            ("env-outer-version-2", [2, P.PROFILE, B.identity_id], "outer envelope version 2 (info consistent)", ["UNSUPPORTED_VERSION"], False),
            ("env-outer-version-0", [0, P.PROFILE, B.identity_id], "outer envelope version 0", ["UNSUPPORTED_VERSION"], False),
            ("env-outer-profile-unknown", [1, "hpke-ed25519.v2", B.identity_id], "unknown profile", ["UNSUPPORTED_PROFILE"], False),
            ("env-outer-profile-case", [1, "HPKE-ED25519.V1", B.identity_id], "profile with different case", ["UNSUPPORTED_PROFILE"], False),
            ("env-outer-recipient-is-sender", [1, P.PROFILE, A.identity_id], "outer recipient = A (sender) but sealed to B", ["WRONG_RECIPIENT"], True),
            ("env-outer-recipient-unknown", [1, P.PROFILE, seed("unknown recipient")], "outer recipient = unknown fingerprint", ["WRONG_RECIPIENT"], True),
            ("env-outer-recipient-31", [1, P.PROFILE, B.identity_id[:31]], "31-byte recipient id", ["INVALID_ARTIFACT"], False),
            ("env-outer-header-4", [1, P.PROFILE, B.identity_id, 0], "outer header with 4 elements", ["INVALID_ARTIFACT"], False),
            ("env-outer-header-2", [1, B.identity_id], "outer header without profile", ["INVALID_ARTIFACT"], False)):
        add(cid, desc, sealB(cid, m1pt, header=hdr), outcome(PR, cats, "outer"), ["outer header"], ["s8", "s8.1"], cddl_ok)
    add("env-array-3", "envelope [header, enc||ct, h'']", enc([hdrB, m1ec, b""]), outcome(PR, ["INVALID_ARTIFACT"], "outer"), ["wrong array length"], ["s8"], False)
    add("env-array-1", "envelope [header]", enc([hdrB]), outcome(PR, ["INVALID_ARTIFACT"], "outer"), ["wrong array length"], ["s8"], False)
    add("env-enc-ct-split", "envelope [header, enc, ct] (enc and ct as separate bstrs)",
        enc([hdrB, M1["hpke"]["enc"], M1["hpke"]["ct"]]), outcome(PR, ["INVALID_ARTIFACT"], "outer"), ["wrong array length"], ["s8"], False)
    body = enc(hdrB) + enc(m1ec)
    add("env-indefinite-array", "envelope as indefinite array", b"\x9f" + body + b"\xff", outcome(PR, ["INVALID_ARTIFACT"], "outer"),
        ["indefinite length"], ["s4.1"], True)
    add("env-array-head-noncanonical", "envelope array head 98 02", b"\x98\x02" + body, outcome(PR, ["INVALID_ARTIFACT"], "outer"),
        ["noncanonical length"], ["s4.1"], True)
    add("env-header-head-noncanonical", "outer header array head 98 03", b"\x82\x98\x03" + enc(hdrB)[1:] + enc(m1ec),
        outcome(PR, ["INVALID_ARTIFACT"], "outer"), ["noncanonical length"], ["s4.1"], True)
    add("env-version-noncanonical", "outer version 1 encoded 18 01", b"\x82\x83\x18\x01" + enc(hdrB)[2:] + enc(m1ec),
        outcome(PR, ["INVALID_ARTIFACT"], "outer"), ["noncanonical int"], ["s4.1"], True)
    add("env-bstr-len-noncanonical", "enc||ct bstr length with 4-byte argument", b"\x82" + enc(hdrB) + cbor.bstr_raw(m1ec, 26),
        outcome(PR, ["INVALID_ARTIFACT"], "outer"), ["noncanonical length"], ["s4.1"], True)
    add("env-bstr-indefinite", "enc||ct as indefinite bstr (enc chunk, ct chunk)", b"\x82" + enc(hdrB) + cbor.indefinite_bstr([m1ec[:32], m1ec[32:]]),
        outcome(PR, ["INVALID_ARTIFACT"], "outer"), ["indefinite length"], ["s4.1"], True)
    add("env-trailing-byte", "valid envelope followed by 00", M1["envelope"] + b"\x00", outcome(PR, ["INVALID_ARTIFACT"], "outer"),
        ["trailing bytes"], ["s4.1"], False)
    add("env-tagged-cose-encrypt0", "valid envelope wrapped in tag 16", b"\xd0" + M1["envelope"], outcome(PR, ["INVALID_ARTIFACT"], "outer"),
        ["tag"], ["s8"], False)
    add("env-enc-ct-47", "enc||ct of 47 bytes (below structural minimum)", enc([hdrB, m1ec[:47]]), outcome(PR, ["INVALID_ARTIFACT"], "outer"),
        ["wrong size"], ["s8", "AppA"], False)
    add("env-enc-ct-48-garbage", "enc||ct of exactly 48 bytes (structurally valid; AEAD fails)", enc([hdrB, m1ec[:48]]),
        outcome(PR, ["DECRYPTION_FAILED"], "hpke"), ["AEAD"], ["s8"], True)
    add("env-header-map", "outer header as a map", enc([{1: 1, 2: P.PROFILE, 3: B.identity_id}, m1ec]), outcome(PR, ["INVALID_ARTIFACT"], "outer"),
        ["wrong type"], ["s8"], False)

    # ---------- HPKE layer: crafted enc that a lax provider would accept
    pkR = B.x_pub
    lo_set = [("u0", 0), ("u1", 1), ("order8-a", 325606250916557431795983626356110631294008115727848805560023387167927233504),
              ("order8-b", 39382357235489614581723060781553021112529911719440698176882885853963445705823),
              ("p-minus-1", p - 1), ("noncanonical-p", p), ("noncanonical-p-plus-1", p + 1)]
    info = P.hpke_info(hdrB)
    for name, u in lo_set + [("u0-bit255", 0 | (1 << 255))]:
        eb = u.to_bytes(32, "little")
        ct = P.crafted_hpke_seal(b"\x00" * 32, eb, pkR, info, m1pt)
        add("env-enc-low-order-%s" % name, "enc is low-order (%s); ciphertext crafted with the all-zero DH result, so an "
            "implementation lacking the zero check would decrypt A's validly signed m1" % name,
            env_bytes(hdrB, eb + ct), outcome(PR, ["DECRYPTION_FAILED", "INVALID_KEY"], "hpke"), ["low-order enc"], ["s5.1", "s8.1"], True,
            plaintext=m1pt, sigok=True)
    # high-bit enc: real DH (bit 255 is masked by RFC 7748 decoding) but the transmitted enc bytes feed kem_context
    skE = c_x.X25519PrivateKey.from_private_bytes(M1["hpke"]["sk_e"])
    dh = skE.exchange(c_x.X25519PublicKey.from_public_bytes(pkR))
    ehb = bytearray(M1["hpke"]["enc"])
    ehb[31] |= 0x80
    ehb = bytes(ehb)
    ct = P.crafted_hpke_seal(dh, ehb, pkR, info, m1pt)
    env_hb = env_bytes(hdrB, ehb + ct)
    # demonstrate the hazard: a masking provider decrypts it
    try:
        lax_ok = P.provider_open(B, ehb + ct, info) == m1pt
    except Exception:
        lax_ok = False
    add("env-enc-high-bit", "enc with bit 255 set; ciphertext crafted so that an RFC 7748 masking provider decrypts m1 successfully",
        env_hb, outcome(PR, ["DECRYPTION_FAILED", "INVALID_KEY"], "hpke"), ["noncanonical enc"], ["s5.1", "s8.1"], True,
        plaintext=m1pt, sigok=True, notes="pyca/cryptography (OpenSSL) HPKE decrypt of this envelope: %s" % ("SUCCEEDS (hazard)" if lax_ok else "fails"))
    # sanity: crafted schedule equals pyhpke on the genuine enc
    assert P.crafted_hpke_seal(dh, M1["hpke"]["enc"], pkR, info, m1pt) == M1["hpke"]["ct"]
    for cid, mutate, desc in (("env-enc-bitflip", lambda b: bytes([b[0] ^ 1]) + b[1:], "bit flip in enc"),
                              ("env-ct-bitflip", lambda b: b[:40] + bytes([b[40] ^ 1]) + b[41:], "bit flip in ciphertext body"),
                              ("env-tag-bitflip", lambda b: b[:-1] + bytes([b[-1] ^ 0x80]), "bit flip in the AEAD tag"),
                              ("env-ct-truncated", lambda b: b[:-1], "ciphertext truncated by one byte"),
                              ("env-ct-extended", lambda b: b + b"\x00", "one byte appended to ciphertext")):
        add(cid, desc, env_bytes(hdrB, mutate(m1ec)), outcome(PR, ["DECRYPTION_FAILED"], "hpke"), ["AEAD"], ["s8.1"], True)
    for cid, inf, desc in (
            ("env-info-wrong-domain", enc(["arqs-e2ee.hpke.v2", hdrB]), "sealed with info domain 'arqs-e2ee.hpke.v2'"),
            ("env-info-header-only", enc(hdrB), "sealed with info = C(outer_header) (no domain wrapper)"),
            ("env-info-empty", b"", "sealed with empty info"),
            ("env-info-noncanonical", b"\x82\x6earqs-e2ee.hpke\x83\x18\x01" + enc(hdrB)[2:], "sealed with info whose header version is encoded 18 01"),
            ("env-info-includes-enc", None, "sealed with info containing the enc bytes")):
        if inf is None:
            ec, h = seal_raw(B.x_pub, hdrB, m1pt, cid, info=b"")  # placeholder to fetch enc
            inf = enc(["arqs-e2ee.hpke", hdrB, h["enc"]])
            hh = P.hpke_seal(B.x_pub, inf, m1pt, seed("hpke ikmE neg " + cid))
            data = env_bytes(hdrB, hh["enc"] + hh["ct"])
        else:
            data = sealB(cid, m1pt, info=inf)
        add(cid, desc, data, outcome(PR, ["DECRYPTION_FAILED"], "hpke"), ["altered info"], ["s8", "AppB"], True, plaintext=m1pt, sigok=True)
    add("env-aad-nonempty", "sealed with aad = info instead of h''", sealB("env-aad-nonempty", m1pt, aad=info),
        outcome(PR, ["DECRYPTION_FAILED"], "hpke"), ["AEAD aad"], ["s8", "AppB"], True, plaintext=m1pt, sigok=True)
    add("env-sealed-to-wrong-key", "header names B but sealed to A's X25519 key", sealB("env-sealed-to-wrong-key", m1pt, to=A),
        outcome(PR, ["DECRYPTION_FAILED"], "hpke"), ["wrong recipient key"], ["s8.1"], True, plaintext=m1pt, sigok=True)
    add("env-header-swapped-after-seal", "sealed for header recipient C (to B's key), header then rewritten to B",
        env_bytes(hdrB, seal_raw(B.x_pub, P.outer_header(C.identity_id), m1pt, "swap")[0]),
        outcome(PR, ["DECRYPTION_FAILED"], "hpke"), ["altered header"], ["s8"], True, plaintext=m1pt, sigok=True)

    # ---------- inner layer (HPKE valid, consistent header)
    def inner_case(cid, desc, signed_pt, exp, defects, refs, inner_cddl, sigok=True, receiver="B", state="paired", to=None,
                   header=None, notes=None, limits=None):
        to = to or IDS[receiver]
        header = header or P.outer_header(to.identity_id)
        data = sealB(cid, signed_pt, header=header, to=to)
        add(cid, desc, data, exp, defects, refs, True, receiver=receiver, state=state, plaintext=signed_pt, sigok=sigok,
            inner_cddl=inner_cddl, notes=notes, limits=limits)

    rnd = seed("random plaintext", 100)
    inner_case("env-inner-not-cbor", "plaintext is 100 random bytes", rnd, outcome(PR, ["INVALID_ARTIFACT"], "inner"), ["inner structure"], ["s8.1"], False, sigok=None)
    inner_case("env-inner-empty", "empty plaintext (enc||ct is exactly 48 bytes, AEAD-valid)", b"", outcome(PR, ["INVALID_ARTIFACT"], "inner"),
               ["inner structure"], ["s8", "s8.1"], False, sigok=None)
    good_items = msg_items()
    good_inner = enc(good_items)
    inner_case("env-inner-untagged", "signed message without tag 18", inner_signed(A, good_inner, tag_head=b""),
               outcome(PR, ["INVALID_ARTIFACT"], "inner"), ["untagged"], ["s4.2"], False)
    inner_case("env-inner-alg-minus8", "inner protected {1:-8}", inner_signed(A, good_inner, protected=bytes.fromhex("a10127")),
               outcome(PR, ["INVALID_ARTIFACT"], "inner"), ["alg -8"], ["s4.2"], False)
    inner_case("env-inner-unprotected-nonempty", "inner unprotected {4: h'00'}", inner_signed(A, good_inner, unprot=enc({4: b"\x00"})),
               outcome(PR, ["INVALID_ARTIFACT"], "inner"), ["unprotected header"], ["s4.2"], False)
    inner_case("env-inner-detached", "inner payload nil (detached)", inner_signed(A, good_inner, payload_item=b"\xf6"),
               outcome(PR, ["INVALID_ARTIFACT"], "inner"), ["detached payload"], ["s4.2"], False)
    ss = P.sig_structure(P.PROTECTED, good_inner)
    sig = A.sign(ss)
    S = int.from_bytes(sig[32:], "little")
    inner_case("env-inner-S-plus-L", "inner signature S+L", inner_signed(A, good_inner, sig_override=sig[:32] + (S + oe.L).to_bytes(32, "little")),
               outcome(PR, ["INVALID_SIGNATURE"], "signature"), ["S+L"], ["s5.1"], True, sigok=False)
    a_scalar, _ = oe.secret_expand(A.ed_seed)
    inner_case("env-inner-small-order-R", "inner R = identity, S = k*a (lax cofactorless verifiers accept)",
               inner_signed(A, good_inner, sig_override=oe.sign_with_scalar(a_scalar, A.ed_pub, 0, ss, R_bytes=oe.compress(oe.IDENT))),
               outcome(PR, ["INVALID_SIGNATURE"], "signature"), ["small-order R"], ["s5.1"], True, sigok=False)
    good_signed = inner_signed(A, good_inner)
    inner_case("env-inner-trailing-byte", "plaintext = valid signed message || 00", good_signed + b"\x00",
               outcome(PR, ["INVALID_ARTIFACT"], "inner"), ["trailing bytes"], ["s4.1"], False)
    inner_case("env-inner-payload-trailing-byte", "embedded message bstr = message || 00 (signed)", inner_signed(A, good_inner + b"\x00"),
               outcome(PR, ["INVALID_ARTIFACT"], "inner"), ["trailing bytes"], ["s4.1"], False)
    inner_case("env-inner-array-head-noncanonical", "inner message array head 98 09 (signed over it)",
               inner_signed(A, b"\x98\x09" + good_inner[1:]), outcome(PR, ["INVALID_ARTIFACT"], "inner"), ["noncanonical length"], ["s4.1"], True)
    inner_case("env-inner-payload-len-noncanonical", "application_payload bstr head 58 03 (signed)",
               inner_signed(A, good_inner[:-4] + b"\x58\x03neg"), outcome(PR, ["INVALID_ARTIFACT"], "inner"), ["noncanonical length"], ["s4.1"], True)
    for cid, kw, desc, cats, cddl_ok in (
            ("env-inner-msgid-15", {"msg_id": seed("x", 15)}, "15-byte message id", ["INVALID_ARTIFACT"], False),
            ("env-inner-msgid-17", {"msg_id": seed("x", 17)}, "17-byte message id", ["INVALID_ARTIFACT"], False),
            ("env-inner-msgid-32", {"msg_id": seed("x", 32)}, "32-byte message id", ["INVALID_ARTIFACT"], False),
            ("env-inner-version-2", {"version": 2}, "message version 2", ["UNSUPPORTED_VERSION"], False),
            ("env-inner-profile-unknown", {"profile": "hpke-ed25519.v2"}, "inner profile differs from outer", ["UNSUPPORTED_PROFILE"], False),
            ("env-inner-domain-wrong", {"domain": "arqs-e2ee.invitation"}, "inner domain 'arqs-e2ee.invitation'", ["INVALID_ARTIFACT"], False),
            ("env-inner-ctx-mismatch", {"ctx": "org.arqs.e2ee.other"}, "inner context differs from receiver/relationship", ["CONTEXT_MISMATCH"], True),
            ("env-inner-ctx-invalid-regex", {"ctx": "org arqs"}, "inner context violates the regex", ["INVALID_ARTIFACT", "CONTEXT_MISMATCH"], False),
            ("env-inner-payload-tstr", {"payload": "neg"}, "application_payload as text string", ["INVALID_ARTIFACT"], False),
            ("env-inner-rel-31", {"rel": REL[:31]}, "31-byte relationship id", ["INVALID_ARTIFACT"], False)):
        inner_case(cid, desc, inner_signed(A, msg_items(**kw)), outcome(PR, cats, "inner"), ["inner field"], ["s7", "s8.1"], cddl_ok)
    inner_case("env-inner-ctx-invalid-utf8", "inner context with invalid UTF-8",
               inner_signed(A, cbor.array_raw([enc(x) for x in good_items[:3]] + [cbor.tstr_bytes(b"org.\xff")] + [enc(x) for x in good_items[4:]])),
               outcome(PR, ["INVALID_ARTIFACT"], "inner"), ["invalid UTF-8"], ["s4.1"], False)
    inner_case("env-inner-array-8", "inner message missing application_payload", inner_signed(A, msg_items()[:8]),
               outcome(PR, ["INVALID_ARTIFACT"], "inner"), ["wrong array length"], ["s7"], False)
    inner_case("env-inner-array-10", "inner message with extra element", inner_signed(A, msg_items() + [b""]),
               outcome(PR, ["INVALID_ARTIFACT"], "inner"), ["wrong array length"], ["s7"], False)
    inner_case("env-inner-recipient-mismatch-A", "outer recipient B, inner recipient A", inner_signed(A, msg_items(recipient_id=A.identity_id)),
               outcome(PR, ["WRONG_RECIPIENT"], "inner"), ["recipient mismatch"], ["s8.1"], True)
    inner_case("env-inner-recipient-mismatch-C", "outer recipient B, inner recipient C", inner_signed(A, msg_items(recipient_id=C.identity_id)),
               outcome(PR, ["WRONG_RECIPIENT"], "inner"), ["recipient mismatch"], ["s8.1"], True)
    inner_case("env-inner-sender-not-peer", "inner sender id = C, signed by A, relationship A-B", inner_signed(A, msg_items(sender_id=C.identity_id)),
               outcome(PR, ["UNKNOWN_PEER", "INVALID_SIGNATURE"], "trust"), ["sender mismatch"], ["s8.1"], True)
    inner_case("env-inner-signed-by-C", "claims sender A on relationship A-B, signed by C", inner_signed(C, msg_items()),
               outcome(PR, ["INVALID_SIGNATURE"], "signature"), ["wrong key"], ["s8.1"], True, sigok=False)
    inner_case("env-inner-sender-is-receiver", "inner sender = B (receiver itself), signed by B", inner_signed(B, msg_items(sender=B, recipient=B)),
               outcome(PR, ["UNKNOWN_PEER", "INVALID_SIGNATURE"], "trust"), ["sender mismatch"], ["s8.1"], True)
    inner_case("env-inner-reflection", "B's own message to A (m2) re-encrypted to B", M2["signed"]["bytes"],
               outcome(PR, ["WRONG_RECIPIENT"], "inner"), ["reflection"], ["s8.1"], True)
    inner_case("env-inner-unknown-relationship", "inner relationship id unknown to B (no pending invitation)",
               inner_signed(A, msg_items(rel=seed("unknown relationship"))), outcome(PR, ["UNKNOWN_PEER"], "trust"),
               ["unknown relationship"], ["s8.2"], True)
    inner_case("env-inner-unknown-relationship-pending", "inner relationship id unknown, B has a pending invitation",
               inner_signed(A, msg_items(rel=seed("unknown relationship"))), outcome("PAIRING_DEFERRED", [], "trust"),
               ["unknown relationship"], ["s8.2"], True, state="paired-plus-pending")
    inner_case("env-unknown-signer-pending", "valid HPKE + signature from unknown identity M, B has a pending invitation",
               inner_signed(M, msg_items(sender=M, rel=seed("M relationship"))), outcome("PAIRING_DEFERRED", [], "trust"),
               ["unknown signer"], ["s8.2"], True, state="B-unpaired-pending",
               notes="No trust or plaintext release; must stay unverified until a pairing completes.")
    inner_case("env-unknown-signer-no-pending", "valid HPKE + signature from unknown identity M, no pending invitation",
               inner_signed(M, msg_items(sender=M, rel=seed("M relationship"))), outcome(PR, ["UNKNOWN_PEER"], "trust"),
               ["unknown signer"], ["s8.2"], True, state="B-fresh")
    inner_case("env-deferral-blocked-by-context", "unknown relationship + pending invitation, but inner context mismatches",
               inner_signed(A, msg_items(rel=seed("unknown relationship"), ctx="org.arqs.e2ee.other")), outcome(PR, ["CONTEXT_MISMATCH"], "inner"),
               ["context mismatch"], ["s8.2"], True, state="B-unpaired-pending")
    inner_case("env-deferral-blocked-by-recipient", "unknown relationship + pending invitation, but inner recipient is C",
               inner_signed(A, msg_items(rel=seed("unknown relationship"), recipient_id=C.identity_id)), outcome(PR, ["WRONG_RECIPIENT"], "inner"),
               ["recipient mismatch"], ["s8.2"], True, state="B-unpaired-pending")
    add("env-deferral-blocked-by-profile", "unknown profile in outer header with pending invitation",
        sealB("env-deferral-blocked-by-profile", m1pt, header=[1, "hpke-ed25519.v2", B.identity_id]),
        outcome(PR, ["UNSUPPORTED_PROFILE"], "outer"), ["outer header"], ["s8.2"], False, state="B-unpaired-pending")
    # ---------- trust-state dependent (valid m1)
    add("env-m1-unpaired-pending", "valid m1 received by B before B knows the relationship, while B has a pending invitation",
        M1["envelope"], outcome("PAIRING_DEFERRED", [], "trust"), ["unknown relationship"], ["s8.2"], True, state="B-unpaired-pending")
    add("env-m1-unpaired-no-pending", "valid m1 at B with no relationship and no pending invitation", M1["envelope"],
        outcome(PR, ["UNKNOWN_PEER"], "trust"), ["unknown relationship"], ["s8.2"], True, state="B-fresh")
    add("env-m1-revoked", "valid m1 after B revoked the relationship", M1["envelope"], outcome(PR, ["PEER_REVOKED"], "trust"),
        ["revoked"], ["s6.4", "s8.2"], True, state="paired-revoked")
    add("env-m1-revoked-plus-pending", "valid m1 after revocation while B has a pending invitation (tombstone blocks deferral)",
        M1["envelope"], outcome(PR, ["PEER_REVOKED"], "trust"), ["revoked"], ["s8.2"], True, state="paired-revoked-plus-pending")
    # signed message for B re-encrypted to C
    hdrC = P.outer_header(C.identity_id)
    for st in ("C-fresh", "C-unpaired-pending"):
        add("env-reencrypted-to-C-%s" % st, "A's signed m1 for B, re-encrypted by an attacker to C (state %s)" % st,
            env_bytes(hdrC, seal_raw(C.x_pub, hdrC, m1pt, "reenc C " + st)[0]), outcome(PR, ["WRONG_RECIPIENT"], "inner"),
            ["wrong recipient"], ["s8.1", "s8.2"], True, receiver="C", state=st, plaintext=m1pt, sigok=True)
    # ---------- size policy (receiver_limits)
    lim = {"max_payload_bytes": 64}
    add("env-payload-at-limit", "64-byte payload with max_payload_bytes = 64", M64["envelope"], outcome("ACCEPTED"), ["size boundary"],
        ["s10"], True, limits=lim, plaintext=M64["signed"]["bytes"], sigok=True)
    add("env-payload-over-limit", "65-byte payload with max_payload_bytes = 64", M65["envelope"], outcome(PR, ["PAYLOAD_TOO_LARGE"], "size"),
        ["size"], ["s10"], True, limits=lim, plaintext=M65["signed"]["bytes"], sigok=True)
    big_env = enc([hdrB, seed("oversize filler", 64 + 1024 + 1)])
    add("env-envelope-over-limit", "envelope larger than max_payload_bytes + 1,024 (64 + 1,024) with garbage ciphertext",
        big_env, outcome(PR, ["PAYLOAD_TOO_LARGE", "INVALID_ARTIFACT"], "size"), ["size"], ["s10"], True, limits=lim,
        notes="len=%d; the size bound must be applied before HPKE work" % len(big_env))

    # ---------- Rev 3 pre-deferral validation (s8.2.1): unknown relationship ID + eligible pending invitation
    # Every case below passes checks 1-6 and 9 of s8.2.1 unless stated; the variable part is one check.
    SIG_ENC = "pre-deferral signature encoding"
    urel = seed("unknown relationship pre-deferral")
    pd_inner = enc(msg_items(rel=urel))
    pd_ss = P.sig_structure(P.PROTECTED, pd_inner)
    pd_sig = A.sign(pd_ss)
    pd_S = int.from_bytes(pd_sig[32:], "little")

    def predefer(cid, desc, sig, exp, expect_reason, notes=None, state="B-unpaired-pending"):
        ok, reasons, _ = oe.v1_verify(A.ed_pub, pd_ss, sig)
        assert not ok and expect_reason in reasons, (cid, reasons)
        # R_not_on_curve needs curve decoding, which is not a pre-deferral check (Rev 4 s8.2.1 item 7, SPEC-18)
        key_independent = [r for r in reasons if (r.startswith("R_") and r != "R_not_on_curve") or r.startswith("S_")
                           or r == "signature_wrong_length"]
        assert bool(key_independent) == (exp["outcome"] == PR), (cid, reasons)
        inner_case(cid, desc, inner_signed(A, pd_inner, sig_override=sig), exp, [SIG_ENC] if key_independent else ["unverifiable signature"],
                   ["s5.1", "s8.2", "s8.2.1"], True, sigok=False, state=state,
                   notes=(notes or "") + (" Oracle (s5.1) reasons: %s." % ", ".join(reasons)))

    predefer("env-predefer-S-ge-L", "unknown relationship, pending invitation: inner signature has S + L (S >= L)",
             pd_sig[:32] + (pd_S + oe.L).to_bytes(32, "little"), outcome(PR, ["INVALID_SIGNATURE"], "signature"), "S_not_reduced",
             notes="Key-independent check (s8.2.1 item 7): rejected without the sender key.")
    a_scalar_pd, _ = oe.secret_expand(A.ed_seed)
    predefer("env-predefer-small-order-R-identity", "unknown relationship, pending invitation: R = identity point (S = k*a)",
             oe.sign_with_scalar(a_scalar_pd, A.ed_pub, 0, pd_ss, R_bytes=oe.compress(oe.IDENT)),
             outcome(PR, ["INVALID_SIGNATURE"], "signature"), "R_small_order",
             notes="Key-independent check (s8.2.1 item 7).")
    t8 = next(q for q in oe.small_order_points() if not oe.is_identity(oe.point_mul(4, q)))
    predefer("env-predefer-small-order-R-order8", "unknown relationship, pending invitation: R = canonical order-8 point",
             oe.compress(t8) + pd_sig[32:], outcome(PR, ["INVALID_SIGNATURE"], "signature"), "R_small_order",
             notes="Key-independent check (s8.2.1 item 7).")
    nonc_R = None
    for yr in range(2, 19):
        e = (p + yr).to_bytes(32, "little")
        i = oe.decode_info(e)
        if i["lax_point"] is not None and not i["small_order"]:
            nonc_R = e
            break
    assert nonc_R is not None
    predefer("env-predefer-noncanonical-R", "unknown relationship, pending invitation: R encodes y >= p (non-small-order point after reduction)",
             nonc_R + pd_sig[32:], outcome(PR, ["INVALID_SIGNATURE"], "signature"), "R_y_noncanonical",
             notes="Key-independent check (s8.2.1 item 7): y = p + %d." % (int.from_bytes(nonc_R, "little") - p))
    predefer("env-predefer-R-sign-bit-x-zero", "unknown relationship, pending invitation: R = y 1 with sign bit set (x = 0)",
             (1 | (1 << 255)).to_bytes(32, "little") + pd_sig[32:], outcome(PR, ["INVALID_SIGNATURE"], "signature"), "R_sign_bit_x_zero",
             notes="Key-independent check (s8.2.1 item 7).")
    off_curve_R = None
    for yr in range(2, 1000):
        e = yr.to_bytes(32, "little")
        i = oe.decode_info(e)
        if i["y_canonical"] and not i["on_curve"]:
            off_curve_R = e
            break
    assert off_curve_R is not None
    predefer("env-predefer-R-not-on-curve", "unknown relationship, pending invitation: R is a canonical y < p (sign bit clear) "
             "with no curve point (x^2 has no square root)", off_curve_R + pd_sig[32:], outcome("PAIRING_DEFERRED", [], "trust"),
             "R_not_on_curve",
             notes="Rev 4 s8.2.1 item 7 (SPEC-18): curve-point decodability of R is not a pre-deferral check; the input is "
                   "deferred and the s8.1 rerun after pairing rejects it (INVALID_SIGNATURE). y = %d." % int.from_bytes(off_curve_R, "little"))
    wrong = A.sign(P.sig_structure(P.PROTECTED, enc(msg_items(rel=urel, payload=b"other content"))))
    predefer("env-predefer-wrong-signature", "unknown relationship, pending invitation: well-encoded 64-byte signature over different content",
             wrong, outcome("PAIRING_DEFERRED", [], "trust"), "cofactorless_equation_fails",
             notes="R canonical and not small order, S < L: the defect is detectable only with the (not yet trusted) sender key, so "
                   "the input is deferred; after pairing, the s8.1 rerun rejects it (INVALID_SIGNATURE).")
    # tombstone matching by relationship ID only (s8.2.1 item 8)
    inner_case("env-predefer-revoked-relationship-id", "inner relationship ID equals B's revoked tombstone; signed by unrelated M "
               "(sender ID M), B has a pending invitation", inner_signed(M, msg_items(sender=M, rel=REL)),
               outcome(PR, ["PEER_REVOKED"], "trust"), ["revoked relationship id"], ["s8.2", "s8.2.1"], True,
               state="paired-revoked-plus-pending",
               notes="Rejected because the relationship ID matches a tombstone, without using any key or the sender ID.")
    inner_case("env-predefer-revoked-sender-fresh-relationship", "inner sender ID equals revoked peer A, fresh relationship ID, "
               "signed by A, B has a pending invitation", inner_signed(A, msg_items(rel=seed("re-pair relationship"))),
               outcome("PAIRING_DEFERRED", [], "trust"), ["revoked peer, new relationship"], ["s8.2", "s8.2.1"], True,
               state="paired-revoked-plus-pending",
               notes="The unauthenticated sender ID MUST NOT be used to reject: a previously revoked peer may legitimately re-pair.")
    # inner payload limit before deferral (s8.2.1 item 6, SPEC-05)
    for cid, n, exp in (("env-predefer-payload-over-limit", 65, outcome(PR, ["PAYLOAD_TOO_LARGE"], "size")),
                        ("env-predefer-payload-at-limit", 64, outcome("PAIRING_DEFERRED", [], "trust"))):
        inner_case(cid, "unknown relationship, pending invitation: %d-byte inner payload with max_payload_bytes = 64" % n,
                   inner_signed(A, msg_items(rel=urel, payload=bytes([0x43]) * n)), exp, ["size boundary"], ["s8.2.1", "s10"], True,
                   state="B-unpaired-pending", limits=lim,
                   notes="The envelope is within 64 + 1,024 bytes; the inner application_payload limit is applied before deferral.")
    return cases


# ============================================================ sequences

def sequences():
    def step(op, receiver, ref, exp, **kw):
        d = {"operation": op, "receiver": receiver, "input_ref": ref, "expected": exp}
        d.update(kw)
        return d
    O = lambda o, *c: {"outcome": o, "category_hint": list(c)}  # noqa: E731
    return [
        {"id": "seq-duplicate-envelope", "state": "paired", "description": "same envelope twice",
         "steps": [step("open-envelope", "B", "valid.messages[0].envelope", O("ACCEPTED")),
                   step("open-envelope", "B", "valid.messages[0].envelope", O("DUPLICATE"))], "spec_refs": ["s9"]},
        {"id": "seq-reencrypted-duplicate", "state": "paired", "description": "same signed message in a different HPKE envelope",
         "steps": [step("open-envelope", "B", "valid.messages[0].envelope", O("ACCEPTED")),
                   step("open-envelope", "B", "valid.extra_messages.m1_reencrypted.envelope", O("DUPLICATE"))], "spec_refs": ["s7", "s9"]},
        {"id": "seq-message-id-conflict", "state": "paired", "description": "same message id, different signed content",
         "steps": [step("open-envelope", "B", "valid.messages[0].envelope", O("ACCEPTED")),
                   step("open-envelope", "B", "valid.extra_messages.m1_conflict.envelope", O("PERMANENT_REJECT", "MESSAGE_ID_CONFLICT"))],
         "spec_refs": ["s9"]},
        {"id": "seq-message-id-conflict-reverse", "state": "paired", "description": "conflicting message first, then original",
         "steps": [step("open-envelope", "B", "valid.extra_messages.m1_conflict.envelope", O("ACCEPTED")),
                   step("open-envelope", "B", "valid.messages[0].envelope", O("PERMANENT_REJECT", "MESSAGE_ID_CONFLICT"))],
         "spec_refs": ["s9"]},
        {"id": "seq-same-id-other-relationship", "state": "B-two-relationships",
         "description": "same message id used by A (relationship 1) and C (relationship 2): independent replay keys",
         "steps": [step("open-envelope", "B", "valid.messages[0].envelope", O("ACCEPTED")),
                   step("open-envelope", "B", "valid.extra_messages.m4_c_to_b_same_id.envelope", O("ACCEPTED"))], "spec_refs": ["s9"]},
        {"id": "seq-out-of-order", "state": "paired", "description": "later message first; both accepted",
         "steps": [step("open-envelope", "B", "valid.messages[2].envelope", O("ACCEPTED")),
                   step("open-envelope", "B", "valid.messages[0].envelope", O("ACCEPTED"))], "spec_refs": ["s2", "s9"]},
        {"id": "seq-revoked-after-accept", "state": "paired", "description": "accept, revoke, replay",
         "steps": [step("open-envelope", "B", "valid.messages[0].envelope", O("ACCEPTED")),
                   step("revoke", "B", "valid.relationship.relationship_id", {"result": "ok"}),
                   step("open-envelope", "B", "valid.messages[0].envelope", O("PERMANENT_REJECT", "PEER_REVOKED")),
                   step("open-envelope", "B", "valid.messages[2].envelope", O("PERMANENT_REJECT", "PEER_REVOKED"))], "spec_refs": ["s6.4", "s9"]},
        {"id": "seq-responder-retry", "state": "B-fresh", "description": "B accepts the same invitation twice: identical stored response bytes",
         "steps": [step("accept-invitation", "B", "valid.invitation.signed_bytes", {"result": "ok", "response_ref": "valid.response.signed_bytes"},
                        approve="valid.identities.A.identity_id"),
                   step("accept-invitation", "B", "valid.invitation.signed_bytes", {"result": "ok", "response_ref": "valid.response.signed_bytes"},
                        approve="valid.identities.A.identity_id")], "spec_refs": ["s6.4"],
         "notes": "Byte equality with valid.response holds because Ed25519 signing is deterministic and the response has no random fields."},
        {"id": "seq-initiator-retry", "state": "A-pending", "description": "A completes with the exact response twice: idempotent",
         "steps": [step("complete-pairing", "A", "valid.response.signed_bytes", {"result": "ok", "relationship_id_ref": "valid.relationship.relationship_id"},
                        approve="valid.identities.B.identity_id"),
                   step("complete-pairing", "A", "valid.response.signed_bytes", {"result": "ok", "relationship_id_ref": "valid.relationship.relationship_id"},
                        approve="valid.identities.B.identity_id")], "spec_refs": ["s6.4"]},
        {"id": "seq-initiator-second-responder", "state": "A-pending",
         "description": "after consuming B's response, a valid response from C to the same invitation is rejected",
         "steps": [step("complete-pairing", "A", "valid.response.signed_bytes", {"result": "ok"}, approve="valid.identities.B.identity_id"),
                   step("complete-pairing", "A", "valid.extra_artifacts.response_from_C.signed_bytes",
                        {"result": "reject", "category_hint": ["PAIRING_ALREADY_USED"]}, approve="valid.identities.C.identity_id")],
         "spec_refs": ["s6.4"]},
        {"id": "seq-deferred-then-paired", "state": "B-unpaired-pending",
         "description": "m1 arrives at B before B learns the relationship (B has its own pending invitation): deferred, no plaintext. "
                        "Note: in this fixture set B's relationship with A is created by B *accepting* A's invitation, which does not "
                        "complete B's own pending invitation; reprocessing is therefore application/carrier policy (s8.2).",
         "steps": [step("open-envelope", "B", "valid.messages[0].envelope", O("PAIRING_DEFERRED"))], "spec_refs": ["s8.2"]},
    ]


# ============================================================ main

def main() -> int:
    if os.path.isdir(CDDL_DIR):
        shutil.rmtree(CDDL_DIR)
    os.makedirs(CDDL_DIR)
    P.self_test_crafted(json.load(open(os.path.join(os.path.dirname(V1_DIR), "external", "derived",
                                                    "hpke_base_x25519_hkdfsha256_aes256gcm.json")))["vectors"][0])
    # sanity of valid objects
    for b in (INV["bytes"], RESP["bytes"], M1["envelope"], M1["signed"]["bytes"], M2["envelope"], M3["envelope"]):
        assert canonical_roundtrip(b)
    common = {"schema": SCHEMA_ID, "notice": TEST_ONLY_NOTICE, "spec": "PROTOCOL_V1.md Draft Revision 4",
              "generator": {"command": ".venv/bin/python -I test-vectors/generator/gen_fixtures.py", "versions": tool_versions()}}
    inv_text = P.artifact_text(INV["bytes"])
    resp_text = P.artifact_text(RESP["bytes"])
    valid = dict(common)
    valid.update({
        "context": CTX,
        "identities": {k: ident_json(v) for k, v in IDS.items()},
        "identity_roles": {"A": "initiator", "B": "responder/receiver", "C": "third party", "M": "unrelated signer (never trusted)"},
        "invitation": {"initiator": "A", "invitation_id": hx(INV_ID), **sign_json(INV), "text": inv_text,
                       "invitation_hash": hx(H(INV["bytes"]))},
        "response": {"responder": "B", "invitation_id": hx(INV_ID), "invitation_hash": hx(H(INV["bytes"])), **sign_json(RESP),
                     "text": resp_text, "response_hash": hx(H(RESP["bytes"]))},
        "relationship": {"initiator": "A", "responder": "B", "hash_input": hx(REL_INPUT), "relationship_id": hx(REL),
                         "profile": P.PROFILE},
        "relationship_2": {"initiator": "C", "responder": "B", "invitation": {"invitation_id": hx(INV2_ID), **sign_json(INV2)},
                           "response": sign_json(RESP2), "relationship_id": hx(REL2)},
        "pending_invitations": {"B": {"invitation_id": hx(BINV_ID), **sign_json(BINV), "text": P.artifact_text(BINV["bytes"])},
                                "C": {"invitation_id": hx(CINV_ID), **sign_json(CINV), "text": P.artifact_text(CINV["bytes"])}},
        "extra_artifacts": {"response_from_C": {"responder": "C", "invitation_id": hx(INV_ID), **sign_json(RESP_C),
                                                "text": P.artifact_text(RESP_C["bytes"])}},
        "messages": [message_json(M1), message_json(M2), message_json(M3)],
        "extra_messages": {"m1_reencrypted": message_json(M1_REENC), "m1_conflict": message_json(M1_CONFLICT),
                           "m4_c_to_b_same_id": message_json(M_CB), "m5_64_bytes": message_json(M64),
                           "m6_65_bytes": message_json(M65)},
        "framing_checks": {"protected_header_cbor": "a10132", "protected_as_bstr": "43a10132", "empty_external_aad": "40",
                           "empty_unprotected_map": "a0", "tag18_array4_prefix": "d284",
                           "sig_structure_synthetic": hx(P.sig_structure(P.PROTECTED, b"\x00"))},
        "states": STATES,
    })
    assert valid["framing_checks"]["sig_structure_synthetic"] == "846a5369676e61747572653143a10132404100"
    # CDDL instances for valid objects
    for nm, ent, data in (("valid-invitation", "invitation-artifact", INV["bytes"]), ("valid-response", "response-artifact", RESP["bytes"]),
                          ("valid-m1-signed", "signed-message", M1["signed"]["bytes"]), ("valid-m1-envelope", "envelope", M1["envelope"]),
                          ("valid-m2-envelope", "envelope", M2["envelope"]), ("valid-m3-envelope", "envelope", M3["envelope"]),
                          ("valid-identity-A", "identity", A.identity_cbor), ("valid-m3-signed", "signed-message", M3["signed"]["bytes"])):
        cddl_instance(nm, ent, data, True)
    # extra CDDL-only boundary instances (context regex / sizes)
    for nm, ctx, ok in (("cddl-ctx-128", "a" * 128, True), ("cddl-ctx-1", "a", True), ("cddl-ctx-129", "a" * 129, False),
                        ("cddl-ctx-trailing-lf", "abc\n", False), ("cddl-ctx-leading-dot", ".abc", False),
                        ("cddl-ctx-embedded-lf", "abc\ndef", False), ("cddl-ctx-unicode", "abé", False)):
        cddl_instance(nm, "invitation-artifact", P.cose_sign1(A, P.invitation_payload(INV_ID, ctx, A))["bytes"], ok)
    write_json("valid.json", valid)
    art = artifact_negatives() + response_negatives()
    d = dict(common)
    d["cases"] = art
    write_json("negative-artifacts.json", d)
    tcases, tinfo = text_negatives()
    d = dict(common)
    d["base_artifact"] = tinfo
    d["cases"] = tcases
    write_json("negative-text.json", d)
    d = dict(common)
    d["cases"] = envelope_negatives()
    write_json("negative-envelopes.json", d)
    d = dict(common)
    d["sequences"] = sequences()
    write_json("sequences.json", d)
    with open(os.path.join(CDDL_DIR, "index.json"), "w", newline="\n") as f:
        json.dump(sorted(cddl_instances, key=lambda r: r["file"]), f, indent=1)
        f.write("\n")
    print(json.dumps({"artifact_cases": len(art), "text_cases": len(tcases),
                      "envelope_cases": len(json.load(open(os.path.join(V1_DIR, "negative-envelopes.json")))["cases"]),
                      "sequences": len(d["sequences"]), "cddl_instances": len(cddl_instances)}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
