"""Reproducible SCHEMA-conformant fixture generator (TEST/FIXTURE TOOLING ONLY).

    python -I tools/gen_fixtures.py [OUTDIR]     # default: ../test-vectors/v1/generated/python

Writes files conforming to test-vectors/v1/SCHEMA.md: valid.json, negative-envelopes.json,
negative-artifacts.json, negative-text.json, sequences.json, plus MANIFEST.json (SHA-256 of
each file). Output is byte-identical across runs with the pinned dependencies.

ALL PRIVATE KEYS, SEEDS AND HPKE EPHEMERAL SECRETS ARE PUBLIC TEST-ONLY VALUES derived from
fixed labels: SHA-256("arqs-e2ee-v1 PUBLIC TEST-ONLY fixture seed:" || "python/" || label).
Deterministic HPKE sealing uses pyhpke with DeriveKeyPair(ikmE) as the ephemeral key; the
production library never accepts a caller-supplied ephemeral key. Encoding uses the Python
implementation's deterministic encoder (wire/cbor); malformed objects are crafted here.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

import cryptography  # noqa: E402
import nacl  # noqa: E402
import pyhpke  # noqa: E402

from arqs_e2ee import cbor, crypto, wire  # noqa: E402
from arqs_e2ee.cbor import EMPTY_MAP, Tag  # noqa: E402
from arqs_e2ee.text import encode_artifact  # noqa: E402

SCHEMA = "arqs-e2ee-v1/fixtures/1"
NOTICE = ("ALL PRIVATE KEYS, SEEDS AND EPHEMERAL SECRETS IN THIS FILE ARE PUBLIC, TEST-ONLY VALUES DERIVED FROM "
          "FIXED LABELS. NEVER USE THEM OUTSIDE TESTS.")
SPEC = "PROTOCOL_V1.md Draft Revision 4"
CONTEXT = "org.arqs.e2ee.test-vectors"
P, L = crypto.P, crypto.L
SUITE = pyhpke.CipherSuite.new(pyhpke.KEMId.DHKEM_X25519_HKDF_SHA256, pyhpke.KDFId.HKDF_SHA256,
                               pyhpke.AEADId.AES256_GCM)
DEFAULT_OUT = os.path.normpath(os.path.join(HERE, "..", "..", "test-vectors", "v1", "generated", "python"))
GENERATOR = {
    "command": ".venv/bin/python -I tools/gen_fixtures.py  (cwd python/)",
    "implementation": "python (arqs_e2ee)",
    "versions": {"python": "%d.%d.%d" % sys.version_info[:3], "cryptography": cryptography.__version__,
                 "PyNaCl": nacl.__version__, "pyhpke": "0.6.5"},
}
STATES = {
    "B-fresh": "Receiver B: identity B only; no relationships, no invitations, empty replay ledger.",
    "A-pending": "Receiver A: identity A with invitation `valid.invitation` PENDING (unexpired, reliable clock); "
                 "no relationships.",
    "paired": "Both A and B hold relationship `valid.relationship.relationship_id` ACTIVE (A initiator, B responder) "
              "with the pinned peer keys from the valid set; empty replay ledgers; no pending invitations.",
    "paired-plus-pending": "As `paired`, and receiver B additionally has `valid.pending_invitations.B` PENDING.",
    "paired-revoked": "As `paired`, but the receiver has REVOKED the relationship (tombstone retained); no pending "
                      "invitations.",
    "paired-revoked-plus-pending": "As `paired-revoked`, and receiver B has `valid.pending_invitations.B` PENDING.",
    "B-unpaired-pending": "Receiver B: no relationships; B's own invitation `valid.pending_invitations.B` PENDING.",
    "C-fresh": "Receiver C: identity C only; no relationships or invitations.",
    "C-unpaired-pending": "Receiver C: no relationships; C's own invitation `valid.pending_invitations.C` PENDING.",
    "B-two-relationships": "Receiver B holds both `valid.relationship` (with A) and `valid.relationship_2` "
                           "(with C) ACTIVE.",
}
PD_NOTE = "Rev 3 pre-deferral rule: every check not needing the trusted sender key passes before PAIRING_DEFERRED."


def H(label: str) -> bytes:
    return hashlib.sha256(b"arqs-e2ee-v1 PUBLIC TEST-ONLY fixture seed:" + ("python/" + label).encode()).digest()


def hx(b: bytes) -> str:
    return b.hex()


class Party:
    def __init__(self, name: str) -> None:
        self.name = name
        self.x_priv = H(name + "/x25519")
        self.seed = H(name + "/ed25519")
        self.kem = crypto.KemPrivateKey(self.x_priv)
        self.sig = crypto.SigningKey(self.seed)
        self.ident = wire.Identity(self.kem.public, self.sig.public)
        self.ident.validate()
        self.id = self.ident.identity_id

    def json(self) -> dict:
        v = self.ident.value()
        return {"context": CONTEXT, "x25519_private": hx(self.x_priv), "ed25519_private_seed": hx(self.seed),
                "x25519_public": hx(self.kem.public), "ed25519_public": hx(self.sig.public),
                "identity_cbor": hx(cbor.encode(v)), "identity_hash_input": hx(cbor.encode([wire.D_IDENTITY, 1, v])),
                "identity_id": hx(self.id)}


def raw_sign1(payload: bytes, key: crypto.SigningKey, protected: bytes = wire.PROTECTED) -> tuple[bytes, bytes]:
    sig = key.sign(cbor.encode([wire.D_SIGNATURE1, protected, b"", payload]))
    return cbor.encode(Tag(18, [protected, EMPTY_MAP, payload, sig])), sig


def with_sig(payload: bytes, sig: bytes) -> bytes:
    return cbor.encode(Tag(18, [wire.PROTECTED, EMPTY_MAP, payload, sig]))


def signed_obj(payload: bytes, key: crypto.SigningKey) -> dict:
    signed, sig = raw_sign1(payload, key)
    return {"payload_cbor": hx(payload), "protected": hx(wire.PROTECTED), "unprotected": hx(cbor.encode(EMPTY_MAP)),
            "external_aad": "", "sig_structure": hx(wire.sig_structure(payload)), "signature": hx(sig),
            "signed_bytes": hx(signed), "sha256": hx(crypto.sha256(signed))}


def det_seal(recipient_x: bytes, info: bytes, pt: bytes, ikm: bytes) -> tuple[bytes, bytes, bytes]:
    eks = SUITE.kem.derive_key_pair(ikm)
    enc, ctx = SUITE.create_sender_context(SUITE.kem.deserialize_public_key(recipient_x), info=info, eks=eks)
    return enc, ctx.seal(pt, aad=b""), eks.private_key.to_private_bytes()


def envelope_to(rcp: Party, signed: bytes, label: str) -> bytes:
    enc, ct, _ = det_seal(rcp.kem.public, wire.hpke_info(rcp.id), signed, H("ikm/" + label))
    return wire.encode_envelope(rcp.id, enc + ct)


def first_k(pred) -> int:  # noqa: ANN001
    return next(k for k in range(2, 10_000) if pred(k.to_bytes(32, "little")))


class Gen:
    def __init__(self) -> None:
        self.A, self.B, self.C, self.M = Party("A"), Party("B"), Party("C"), Party("M")
        self.env_cases: list[dict] = []
        self.art_cases: list[dict] = []
        self.text_cases: list[dict] = []

    # --- valid set ---------------------------------------------------------------------
    def invitation(self, owner: Party, label: str) -> dict:
        inv_id = H("invitation-id/" + label)
        so = signed_obj(wire.invitation_payload(inv_id, CONTEXT, owner.ident), owner.sig)
        so.update({"initiator": owner.name, "invitation_id": hx(inv_id),
                   "text": encode_artifact(bytes.fromhex(so["signed_bytes"])), "invitation_hash": so["sha256"]})
        return so

    def response(self, responder: Party, inv: dict) -> dict:
        so = signed_obj(wire.response_payload(bytes.fromhex(inv["invitation_id"]), bytes.fromhex(inv["sha256"]),
                                              CONTEXT, responder.ident), responder.sig)
        so.update({"responder": responder.name, "invitation_id": inv["invitation_id"],
                   "invitation_hash": inv["sha256"], "text": encode_artifact(bytes.fromhex(so["signed_bytes"])),
                   "response_hash": so["sha256"]})
        return so

    def message(self, label: str, snd: Party, rcp: Party, relid: bytes, mid: bytes, payload: bytes,
                ikm_label: str | None = None) -> dict:
        inner = wire.message_payload(CONTEXT, relid, snd.id, rcp.id, mid, payload)
        so = signed_obj(inner, snd.sig)
        info = wire.hpke_info(rcp.id)
        ikm = H("ikm/" + (ikm_label or label))
        enc, ct, ske = det_seal(rcp.kem.public, info, bytes.fromhex(so["signed_bytes"]), ikm)
        env = wire.encode_envelope(rcp.id, enc + ct)
        return {"label": label, "sender": snd.name, "recipient": rcp.name, "relationship_id": hx(relid),
                "message_id": hx(mid), "application_payload": hx(payload), "inner_message_cbor": hx(inner),
                "signed_message": so, "outer_header_cbor": hx(cbor.encode(wire.outer_header(rcp.id))),
                "hpke_info": hx(info), "hpke_aad": "",
                "hpke_suite": {"mode": 0, "kem_id": 32, "kdf_id": 1, "aead_id": 2},
                "hpke_ikm_e": hx(ikm), "hpke_sk_e": hx(ske), "hpke_pk_e": hx(enc), "enc": hx(enc), "ct": hx(ct),
                "enc_and_ct": hx(enc + ct), "envelope": hx(env), "envelope_sha256": hx(crypto.sha256(env)),
                "replay_key": {"local_identity_id": hx(rcp.id), "relationship_id": hx(relid),
                               "sender_identity_id": hx(snd.id), "message_id": hx(mid)},
                "replay_digest": hx(crypto.sha256(inner))}

    def valid(self) -> dict:
        A, B, C, M = self.A, self.B, self.C, self.M
        inv = self.invitation(A, "A-main")
        resp = self.response(B, inv)
        rel_input = cbor.encode([wire.D_RELATIONSHIP, 1, bytes.fromhex(inv["sha256"]), bytes.fromhex(resp["sha256"])])
        rel = crypto.sha256(rel_input)
        inv2 = self.invitation(C, "C-to-B")
        resp2 = self.response(B, inv2)
        rel2 = wire.relationship_id(bytes.fromhex(inv2["signed_bytes"]), bytes.fromhex(resp2["signed_bytes"]))
        mid1 = H("mid/m1")[:16]
        p1 = b"hello B, from A (python generator, public test-only payload)"
        m1 = self.message("m1 A->B", A, B, rel, mid1, p1)
        extra = {
            "m1_reencrypted": self.message("m1 A->B", A, B, rel, mid1, p1, ikm_label="m1 reencrypted"),
            "m1_conflict": self.message("m1 conflict", A, B, rel, mid1, b"different content, same message id"),
            "m4_c_to_b_same_id": self.message("m4 C->B same id as m1", C, B, rel2, mid1, p1),
            "m5_64_bytes": self.message("m5 A->B 64 bytes", A, B, rel, H("mid/m5")[:16], b"A" * 64),
            "m6_65_bytes": self.message("m6 A->B 65 bytes", A, B, rel, H("mid/m6")[:16], b"B" * 65),
        }
        assert extra["m1_reencrypted"]["signed_message"] == m1["signed_message"]
        assert extra["m1_reencrypted"]["envelope"] != m1["envelope"]
        self.rel = rel
        return {
            "context": CONTEXT,
            "identities": {p.name: p.json() for p in (A, B, C, M)},
            "identity_roles": {"A": "initiator", "B": "responder/receiver", "C": "third party",
                               "M": "unrelated signer (never trusted)"},
            "invitation": inv, "response": resp,
            "relationship": {"initiator": "A", "responder": "B", "hash_input": hx(rel_input),
                             "relationship_id": hx(rel), "profile": wire.PROFILE},
            "relationship_2": {"initiator": "C", "responder": "B", "invitation": inv2, "response": resp2,
                               "relationship_id": hx(rel2)},
            "pending_invitations": {"B": self.invitation(B, "B-pending"), "C": self.invitation(C, "C-pending")},
            "extra_artifacts": {"response_from_C": self.response(C, inv)},
            "messages": [m1, self.message("m2 B->A", B, A, rel, H("mid/m2")[:16], bytes(range(256))),
                         self.message("m3 A->B empty", A, B, rel, H("mid/m3")[:16], b"")],
            "extra_messages": extra,
            "framing_checks": {"protected_header_cbor": hx(cbor.encode({1: -19})),
                               "protected_as_bstr": hx(cbor.encode(wire.PROTECTED)),
                               "empty_external_aad": hx(cbor.encode(b"")),
                               "empty_unprotected_map": hx(cbor.encode(EMPTY_MAP)),
                               "tag18_array4_prefix": "d284",
                               "sig_structure_synthetic": hx(wire.sig_structure(b"\x00"))},
            "states": STATES,
        }

    # --- cases ---------------------------------------------------------------------------
    def ecase(self, cid, desc, receiver, state, data, outcome, hints, stage, defects, refs, sig_valid, pt=None,
              limits=None, notes=None):  # noqa: ANN001
        c = {"id": cid, "description": desc, "operation": "open-envelope", "receiver": receiver, "state": state,
             "input_hex": hx(data)}
        if limits:
            c["receiver_limits"] = limits
        if pt is not None:
            c["hpke_plaintext_hex"] = hx(pt)
        c["expected"] = {"outcome": outcome, "category_hint": hints, **({"stage": stage} if stage else {})}
        c.update({"defects": defects, "spec_refs": refs, "signature_valid": sig_valid})
        if notes:
            c["notes"] = notes
        self.env_cases.append(c)

    def envelopes(self, v: dict) -> None:
        A, B, M = self.A, self.B, self.M
        rel = self.rel
        m1_env = bytes.fromhex(v["messages"][0]["envelope"])
        self.ecase("py-env-valid-m1", "valid m1 A->B", "B", "paired", m1_env, "ACCEPTED", [], None, [], ["s8"], True)
        self.ecase("py-env-valid-m2-to-A", "valid m2 B->A (bytes 00..ff)", "A", "paired",
                   bytes.fromhex(v["messages"][1]["envelope"]), "ACCEPTED", [], None, [], ["s8"], True)
        self.ecase("py-env-m1-revoked", "m1 after the receiver revoked the relationship", "B", "paired-revoked",
                   m1_env, "PERMANENT_REJECT", ["PEER_REVOKED"], "trust", ["revoked"], ["s6.4", "s8.2"], True)
        self.ecase("py-env-payload-at-limit", "64-byte payload with a 64-byte receiver limit", "B", "paired",
                   bytes.fromhex(v["extra_messages"]["m5_64_bytes"]["envelope"]), "ACCEPTED", [], None, [], ["s10"],
                   True, limits={"max_payload_bytes": 64})
        self.ecase("py-env-payload-over-limit", "65-byte payload with a 64-byte receiver limit", "B", "paired",
                   bytes.fromhex(v["extra_messages"]["m6_65_bytes"]["envelope"]), "PERMANENT_REJECT",
                   ["PAYLOAD_TOO_LARGE"], "inner", ["payload>limit"], ["s10"], True, limits={"max_payload_bytes": 64})

        # Rev 3 pre-deferral rule: unknown relationship while receiver B has a PENDING invitation
        unknown_rel = H("unknown-relationship")

        def inner(snd: Party, relid: bytes, label: str, payload: bytes = b"pre-deferral probe") -> bytes:
            return wire.message_payload(CONTEXT, relid, snd.id, B.id, H("mid/" + label)[:16], payload)

        def to_b(signed: bytes, label: str) -> bytes:
            return envelope_to(B, signed, "pd/" + label)

        inner_m = inner(M, unknown_rel, "pd-m")
        good, gsig = raw_sign1(inner_m, M.sig)
        R, S = gsig[:32], int.from_bytes(gsig[32:], "little")

        def bad_sig(cid, desc, sig, defect, label, notes=PD_NOTE):  # noqa: ANN001
            x = with_sig(inner_m, sig)
            self.ecase(cid, desc, "B", "B-unpaired-pending", to_b(x, label), "PERMANENT_REJECT",
                       ["INVALID_SIGNATURE"], "signature", [defect], ["s5.1", "s8.2"], False, pt=x, notes=notes)

        self.ecase("pd-unknown-signer-deferred", "unknown relationship, validly signed by unrelated M, B has a "
                   "pending invitation", "B", "B-unpaired-pending", to_b(good, "ok"), "PAIRING_DEFERRED", [], None,
                   [], ["s8.2"], True, pt=good, notes=PD_NOTE)
        self.ecase("pd-no-pending", "as pd-unknown-signer-deferred, but no pending invitation", "B", "B-fresh",
                   to_b(good, "ok"), "PERMANENT_REJECT", ["UNKNOWN_PEER"], "pairing", ["no pending invitation"],
                   ["s8.2"], True, pt=good)
        self.ecase("pd-unknown-relationship-paired-plus-pending", "paired receiver with a pending invitation; "
                   "unknown relationship from M", "B", "paired-plus-pending", to_b(good, "ok"), "PAIRING_DEFERRED",
                   [], None, [], ["s8.2"], True, pt=good, notes=PD_NOTE)
        bad_sig("pd-sig-S-plus-L", "unknown relationship; S + L", R + (S + L).to_bytes(32, "little"), "S >= L", "spl")
        bad_sig("pd-sig-S-eq-L", "unknown relationship; S = L", R + L.to_bytes(32, "little"), "S >= L", "sel")
        bad_sig("pd-sig-S-max", "unknown relationship; S = 2^256 - 1", R + b"\xff" * 32, "S >= L", "smax")
        for i, so in enumerate(sorted(crypto.ED25519_SMALL_ORDER)):
            bad_sig(f"pd-sig-R-small-order-{i}", f"unknown relationship; R = small-order encoding {so.hex()[:8]}..",
                    so + gsig[32:], "R small order", f"rso{i}")
        for i, so in enumerate(sorted(crypto.ED25519_X0_SIGN1)):
            bad_sig(f"pd-sig-R-sign-bit-x0-{i}", "unknown relationship; R has the sign bit set with x = 0",
                    so + gsig[32:], "R noncanonical sign", f"rx0{i}")
        k = first_k(lambda e: crypto.ed25519_decodes(e) and e not in crypto.ED25519_SMALL_ORDER)
        bad_sig("pd-sig-R-noncanonical-y", f"unknown relationship; R encodes y = p + {k} (noncanonical; the reduced "
                "point has large order)", (P + k).to_bytes(32, "little") + gsig[32:], "R y >= p", "rnc")
        k2 = first_k(lambda e: not crypto.ed25519_decodes(e))
        x = with_sig(inner_m, k2.to_bytes(32, "little") + gsig[32:])
        self.ecase("pd-sig-R-not-on-curve", f"unknown relationship; R encodes canonical y = {k2} with no valid x",
                   "B", "B-unpaired-pending", to_b(x, "rnoc"), "PAIRING_DEFERRED", [], None, ["R not decodable"],
                   ["s5.1", "s8.2.1"], False, pt=x,
                   notes=PD_NOTE + " R decodability is not a pre-deferral check (s8.2.1, SPEC-18): deferred, "
                                   "rejected by the full rerun after pairing.")
        bad_sig("pd-sig-all-zero", "unknown relationship; all-zero signature (R = small-order y = 0)",
                b"\x00" * 64, "R small order", "zero")
        big, _ = raw_sign1(inner(M, unknown_rel, "pd-big", b"C" * 65), M.sig)
        self.ecase("pd-payload-over-limit", "unknown relationship; 65-byte payload with a 64-byte receiver limit",
                   "B", "B-unpaired-pending", to_b(big, "big"), "PERMANENT_REJECT", ["PAYLOAD_TOO_LARGE"], "inner",
                   ["payload>limit"], ["s8.2", "s10"], True, pt=big, limits={"max_payload_bytes": 64}, notes=PD_NOTE)
        tomb, _ = raw_sign1(inner(M, rel, "pd-tomb"), M.sig)
        self.ecase("pd-tombstone-relationship-id", "inner relationship_id = the revoked relationship, signed by "
                   "unrelated M; B has a pending invitation", "B", "paired-revoked-plus-pending", to_b(tomb, "tomb"),
                   "PERMANENT_REJECT", ["PEER_REVOKED"], "trust", ["tombstone"], ["s6.4", "s8.2"], False, pt=tomb,
                   notes=PD_NOTE + " A tombstone matches on relationship ID, never on the claimed sender.")
        repair, _ = raw_sign1(inner(A, H("re-pairing relationship"), "pd-repair"), A.sig)
        self.ecase("pd-revoked-peer-new-relationship", "revoked peer A with a new unknown relationship ID; B has a "
                   "pending invitation", "B", "paired-revoked-plus-pending", to_b(repair, "repair"),
                   "PAIRING_DEFERRED", [], None, [], ["s8.2"], True, pt=repair,
                   notes=PD_NOTE + " The inner sender ID is not used to reject: a revoked peer may re-pair.")

    def acase(self, cid, desc, op, data, result, hints, stage, defects, refs, sig_valid, rejected_by=None):  # noqa: ANN001
        receiver, state = ("B", "B-fresh") if op == "accept-invitation" else ("A", "A-pending")
        exp = {"result": result, "category_hint": hints, **({"stage": stage} if stage else {})}
        if rejected_by:
            exp["rejected_by"] = rejected_by
        self.art_cases.append({"id": cid, "description": desc, "operation": op, "receiver": receiver,
                               "state": state, "input_hex": hx(data), "expected": exp, "defects": defects,
                               "spec_refs": refs, "signature_valid": sig_valid})

    def artifacts(self, v: dict) -> None:
        A, B = self.A, self.B
        inv, resp = v["invitation"], v["response"]
        payload = bytes.fromhex(inv["payload_cbor"])
        signed = bytes.fromhex(inv["signed_bytes"])
        sig = bytes.fromhex(inv["signature"])
        self.acase("py-inv-valid", "valid invitation", "accept-invitation", signed, "accept", [], None, [],
                   ["s6.1"], True)
        self.acase("py-inv-alg-minus8", "protected {1: -8}, validly signed over it", "accept-invitation",
                   raw_sign1(payload, A.sig, bytes.fromhex("a10127"))[0], "reject", ["INVALID_ARTIFACT"],
                   "structure", ["alg -8"], ["s4.2"], True)
        self.acase("py-inv-trailing-byte", "trailing 0x00 after the COSE object", "accept-invitation",
                   signed + b"\x00", "reject", ["INVALID_ARTIFACT"], "structure", ["trailing"], ["s4.1"], True)
        self.acase("py-inv-S-plus-L", "signature S + L", "accept-invitation",
                   with_sig(payload, sig[:32] + (int.from_bytes(sig[32:], "little") + L).to_bytes(32, "little")),
                   "reject", ["INVALID_SIGNATURE"], "signature", ["S >= L"], ["s5.1"], False)
        lo = cbor.encode([wire.D_INVITATION, 1, H("invitation-id/lo"), CONTEXT, [1, b"\x00" * 32, A.sig.public],
                          [wire.PROFILE]])
        self.acase("py-inv-x25519-zero", "identity x25519 = 0 (low order), validly signed by A",
                   "accept-invitation", raw_sign1(lo, A.sig)[0], "reject", ["INVALID_KEY", "INVALID_ARTIFACT"],
                   "identity", ["low-order"], ["s5.1"], True)
        noc = first_k(lambda e: not crypto.ed25519_decodes(e))
        nc = cbor.encode([wire.D_INVITATION, 1, H("invitation-id/noc"), CONTEXT,
                          [1, A.kem.public, noc.to_bytes(32, "little")], [wire.PROFILE]])
        self.acase("py-inv-ed25519-not-on-curve", f"identity ed25519 = canonical y {noc} with no valid x (signed "
                   "with A's real key)", "accept-invitation", raw_sign1(nc, A.sig)[0], "reject",
                   ["INVALID_KEY", "INVALID_SIGNATURE"], "identity", ["A not decodable"], ["s5.1"], False)
        other = cbor.encode([wire.D_INVITATION, 1, H("invitation-id/ctx"), "org.arqs.e2ee.other", A.ident.value(),
                             [wire.PROFILE]])
        self.acase("py-inv-ctx-mismatch", "valid invitation for another context", "accept-invitation",
                   raw_sign1(other, A.sig)[0], "reject", ["CONTEXT_MISMATCH"], "context", ["context"], ["s6.1"],
                   True, rejected_by=["accept-invitation"])
        self_inv = cbor.encode([wire.D_INVITATION, 1, H("invitation-id/self"), CONTEXT, B.ident.value(),
                                [wire.PROFILE]])
        self.acase("py-inv-self-pairing", "invitation carrying the receiver's own identity", "accept-invitation",
                   raw_sign1(self_inv, B.sig)[0], "reject", ["PAIRING_CONFLICT"], "pairing", ["self"], ["s6.4"],
                   True, rejected_by=["accept-invitation"])
        wrong = wire.response_payload(bytes.fromhex(inv["invitation_id"]), H("not the invitation hash"), CONTEXT,
                                      B.ident)
        self.acase("py-resp-wrong-invitation-hash", "response binding a different invitation hash",
                   "complete-pairing", raw_sign1(wrong, B.sig)[0], "reject", ["PAIRING_CONFLICT"], "pairing",
                   ["invitation_hash"], ["s6.2"], True, rejected_by=["complete-pairing"])
        self.acase("py-resp-is-invitation", "the invitation itself given to completion", "complete-pairing", signed,
                   "reject", ["INVALID_ARTIFACT"], "structure", ["wrong kind"], ["s6.2"], True)
        self.acase("py-resp-valid", "valid response", "complete-pairing", bytes.fromhex(resp["signed_bytes"]),
                   "accept", [], None, [], ["s6.2"], True)

    def tcase(self, cid, desc, text, result, defects, **extra) -> None:  # noqa: ANN001
        self.text_cases.append({"id": cid, "description": desc, "operation": "decode-artifact-text", "receiver": "B",
                                "state": "B-fresh", "input_text": text,
                                "expected": {"result": result,
                                             "category_hint": [] if result == "accept" else ["INVALID_ARTIFACT"],
                                             "stage": "text", **extra},
                                "defects": defects, "spec_refs": ["s4.3"], "signature_valid": None})

    def texts(self, v: dict) -> None:
        good = v["invitation"]["text"]
        body = good[len("e2ee1:"):]
        signed = bytes.fromhex(v["invitation"]["signed_bytes"])
        self.tcase("py-text-padded", "standard padding appended", good + "=" * (-len(body) % 4 or 2), "reject",
                   ["padding"])
        self.tcase("py-text-uppercase-prefix", "E2EE1: prefix", "E2EE1:" + body, "reject", ["prefix"])
        self.tcase("py-text-internal-space", "space inside the Base64URL body", good[:40] + " " + good[40:],
                   "reject", ["whitespace"])
        std = base64.b64encode(signed).rstrip(b"=").decode()
        assert std != body, "fixture invitation must exercise the URL-safe alphabet"
        self.tcase("py-text-standard-alphabet", "standard Base64 alphabet", "e2ee1:" + std, "reject", ["alphabet"])
        # Rev 4 section 4.3 (SPEC-06b): trimming exactly SP/HT/CR/LF is mandatory.
        self.tcase("py-text-exterior-whitespace", "leading/trailing ASCII whitespace", "\n " + good + " \r\n",
                   "accept", ["exterior whitespace"], if_accept_bytes_hex=hx(signed))


def sequences() -> list[dict]:
    def st(op, receiver, ref, expected, **kw):  # noqa: ANN001
        return {"operation": op, "receiver": receiver, "input_ref": ref, **kw, "expected": expected}

    acc = {"outcome": "ACCEPTED", "category_hint": []}
    dup = {"outcome": "DUPLICATE", "category_hint": []}
    return [
        {"id": "py-seq-duplicate-reencrypted-conflict", "state": "paired",
         "description": "accept, replay, re-encryption of the same signed message, message-ID conflict",
         "steps": [st("open-envelope", "B", "valid.messages[0].envelope", acc),
                   st("open-envelope", "B", "valid.messages[0].envelope", dup),
                   st("open-envelope", "B", "valid.extra_messages.m1_reencrypted.envelope", dup),
                   st("open-envelope", "B", "valid.extra_messages.m1_conflict.envelope",
                      {"outcome": "PERMANENT_REJECT", "category_hint": ["MESSAGE_ID_CONFLICT"]})],
         "spec_refs": ["s9"]},
        {"id": "py-seq-revoke", "state": "paired", "description": "accept, revoke (twice, idempotent), replay",
         "steps": [st("open-envelope", "B", "valid.messages[2].envelope", acc),
                   st("revoke", "B", "valid.relationship.relationship_id", {"result": "ok"}),
                   st("revoke", "B", "valid.relationship.relationship_id", {"result": "ok"}),
                   st("open-envelope", "B", "valid.messages[0].envelope",
                      {"outcome": "PERMANENT_REJECT", "category_hint": ["PEER_REVOKED"]})],
         "spec_refs": ["s6.4"]},
        {"id": "py-seq-initiator-retries", "state": "A-pending",
         "description": "initiator completes, exact retry is idempotent, competing response rejected, then receives",
         "steps": [st("complete-pairing", "A", "valid.response.signed_bytes",
                      {"result": "ok", "relationship_id_ref": "valid.relationship.relationship_id"},
                      approve="valid.identities.B.identity_id"),
                   st("complete-pairing", "A", "valid.response.signed_bytes",
                      {"result": "ok", "relationship_id_ref": "valid.relationship.relationship_id"},
                      approve="valid.identities.B.identity_id"),
                   st("complete-pairing", "A", "valid.extra_artifacts.response_from_C.signed_bytes",
                      {"result": "reject", "category_hint": ["PAIRING_ALREADY_USED"]},
                      approve="valid.identities.C.identity_id"),
                   st("open-envelope", "A", "valid.messages[1].envelope", acc)],
         "spec_refs": ["s6.4"]},
        {"id": "py-seq-responder-two-relationships", "state": "B-fresh",
         "description": "B answers A and C (exact stored responses); the same message ID in both is independent",
         "steps": [st("accept-invitation", "B", "valid.invitation.signed_bytes",
                      {"result": "ok", "response_ref": "valid.response.signed_bytes"},
                      approve="valid.identities.A.identity_id"),
                   st("accept-invitation", "B", "valid.invitation.signed_bytes",
                      {"result": "ok", "response_ref": "valid.response.signed_bytes"},
                      approve="valid.identities.A.identity_id"),
                   st("accept-invitation", "B", "valid.relationship_2.invitation.signed_bytes",
                      {"result": "ok", "response_ref": "valid.relationship_2.response.signed_bytes"},
                      approve="valid.identities.C.identity_id"),
                   st("open-envelope", "B", "valid.messages[0].envelope", acc),
                   st("open-envelope", "B", "valid.extra_messages.m4_c_to_b_same_id.envelope", acc)],
         "spec_refs": ["s6.4", "s9"]},
    ]


def main(outdir: str) -> int:
    os.makedirs(outdir, exist_ok=True)
    g = Gen()
    common = {"schema": SCHEMA, "notice": NOTICE, "spec": SPEC, "generator": GENERATOR}
    valid = {**common, **g.valid()}
    g.envelopes(valid)
    g.artifacts(valid)
    g.texts(valid)
    files = {
        "valid.json": valid,
        "negative-envelopes.json": {**common, "cases": g.env_cases},
        "negative-artifacts.json": {**common, "cases": g.art_cases},
        "negative-text.json": {**common, "base_artifact": {"artifact": "invitation", "text": valid["invitation"]["text"]},
                               "cases": g.text_cases},
        "sequences.json": {**common, "sequences": sequences()},
    }
    digests = {}
    for name, obj in files.items():
        data = (json.dumps(obj, indent=1, ensure_ascii=True) + "\n").encode("ascii")
        with open(os.path.join(outdir, name), "wb") as f:
            f.write(data)
        digests[name] = hashlib.sha256(data).hexdigest()
    with open(os.path.join(outdir, "MANIFEST.json"), "wb") as f:
        f.write((json.dumps({"generator": GENERATOR, "sha256": digests}, indent=1, sort_keys=True) + "\n").encode())
    print(json.dumps({"out": outdir, "files": sorted(files), "envelope_cases": len(g.env_cases),
                      "artifact_cases": len(g.art_cases), "text_cases": len(g.text_cases),
                      "sequences": len(files["sequences.json"]["sequences"])}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1] if len(sys.argv) > 1 else DEFAULT_OUT))
