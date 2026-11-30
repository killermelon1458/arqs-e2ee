"""``verify-vectors``: check fixture files (format ``arqs-e2ee-python-fixtures/1``, see README).

Uses only production code paths (no deterministic HPKE): envelopes are opened, artifacts
parsed/verified, derivations recomputed, deterministic Ed25519 signatures re-derived.
Outcome classification is normative and counted as pass/fail; the precise category is
implementation-defined and reported separately as ``category_mismatches``.
"""
from __future__ import annotations

import json
import os

from . import cbor, crypto, wire
from .api import E2EE
from .cbor import EMPTY_MAP, Tag
from .clock import ManualClock
from .errors import E2EEError, Outcome
from .testing import engine_from_keys, import_pending_invitation
from .text import decode_artifact, encode_artifact

FORMAT = "arqs-e2ee-python-fixtures/1"


class _Run:
    def __init__(self) -> None:
        self.passed = 0
        self.failures: list[dict] = []
        self.category_mismatches: list[dict] = []

    def check(self, name: str, ok: bool, **info) -> bool:
        if ok:
            self.passed += 1
        else:
            self.failures.append({"check": name, **info})
        return ok

    def cat(self, name: str, expected, actual) -> None:  # noqa: ANN001
        if expected is not None and expected != actual:
            self.category_mismatches.append({"case": name, "expected": expected, "actual": actual})


def _load(d: str, name: str) -> dict:
    with open(os.path.join(d, name), "r", encoding="utf-8") as f:
        obj = json.load(f)
    if obj.get("format") != FORMAT:
        raise ValueError(f"{name}: unsupported fixture format")
    return obj


def _b(h: str) -> bytes:
    return bytes.fromhex(h)


def _framing(run: _Run, fx: dict) -> None:
    computed = {
        "C({1: -19})": cbor.encode({1: -19}),
        "protected header as bstr": cbor.encode(wire.PROTECTED),
        "empty external AAD": cbor.encode(b""),
        "empty unprotected map": cbor.encode(EMPTY_MAP),
        "COSE tag 18 + 4-array header": cbor.encode(Tag(18, [0, 0, 0, 0]))[:2],
        "C([\"Signature1\", h'a10132', h'', h'00'])": wire.sig_structure(b"\x00"),
    }
    for c in fx["cases"]:
        run.check("framing:" + c["value"], computed.get(c["value"], b"").hex() == c["hex"])


def _transcript(run: _Run, t: dict, d: str) -> tuple[E2EE, E2EE, bytes]:
    ctx = t["context"]
    parties = {}
    for name, p in t["parties"].items():
        kem = crypto.KemPrivateKey(_b(p["TEST_ONLY_x25519_private"]))
        sig = crypto.SigningKey(_b(p["TEST_ONLY_ed25519_seed"]))
        ident = wire.Identity(kem.public, sig.public)
        run.check(f"{name}:x25519_public", kem.public.hex() == p["x25519_public"])
        run.check(f"{name}:ed25519_public", sig.public.hex() == p["ed25519_public"])
        run.check(f"{name}:identity_cbor", cbor.encode(ident.value()).hex() == p["identity_cbor"])
        run.check(f"{name}:identity_hash_input",
                  cbor.encode([wire.D_IDENTITY, 1, ident.value()]).hex() == p["identity_hash_input"])
        run.check(f"{name}:identity_id", ident.identity_id.hex() == p["identity_id"])
        parties[name] = (kem, sig, ident)
    run.check("cose_protected", wire.PROTECTED.hex() == t["cose_protected"])
    (_ka, sa, ia), (_kb, sb, ib) = parties["A"], parties["B"]
    inv, resp = t["invitation"], t["response"]
    inv_signed = decode_artifact(inv["text"])
    run.check("invitation:text", inv_signed.hex() == inv["signed"] and encode_artifact(inv_signed) == inv["text"])
    pi = wire.parse_pairing_artifact(inv_signed)
    run.check("invitation:payload", pi.payload.hex() == inv["payload_cbor"]
              and wire.invitation_payload(_b(inv["invitation_id"]), ctx, ia) == pi.payload)
    run.check("invitation:sig_structure", wire.sig_structure(pi.payload).hex() == inv["sig_structure"])
    run.check("invitation:signature_deterministic", sa.sign(wire.sig_structure(pi.payload)).hex() == inv["signature"])
    run.check("invitation:hash", crypto.sha256(inv_signed).hex() == inv["invitation_hash"])
    resp_signed = decode_artifact(resp["text"])
    pr = wire.parse_pairing_artifact(resp_signed)
    run.check("response:text", resp_signed.hex() == resp["signed"])
    run.check("response:payload", pr.payload.hex() == resp["payload_cbor"] and wire.response_payload(
        _b(inv["invitation_id"]), _b(inv["invitation_hash"]), ctx, ib) == pr.payload)
    run.check("response:sig_structure", wire.sig_structure(pr.payload).hex() == resp["sig_structure"])
    run.check("response:signature_deterministic", sb.sign(wire.sig_structure(pr.payload)).hex() == resp["signature"])
    run.check("response:hash", crypto.sha256(resp_signed).hex() == resp["response_hash"])
    run.check("relationship_hash_input", cbor.encode([wire.D_RELATIONSHIP, 1, crypto.sha256(inv_signed),
                                                      crypto.sha256(resp_signed)]).hex() == t["relationship_hash_input"])
    rel = wire.relationship_id(inv_signed, resp_signed)
    run.check("relationship_id", rel.hex() == t["relationship_id"])

    clock = ManualClock(t["invitation_created_ms"] + 1000)
    pa, pb = t["parties"]["A"], t["parties"]["B"]
    A = engine_from_keys(_b(pa["TEST_ONLY_x25519_private"]), _b(pa["TEST_ONLY_ed25519_seed"]), ctx, clock=clock)
    B = engine_from_keys(_b(pb["TEST_ONLY_x25519_private"]), _b(pb["TEST_ONLY_ed25519_seed"]), ctx, clock=clock)
    import_pending_invitation(A, inv_signed, created_ms=t["invitation_created_ms"], lifetime_ms=t["invitation_lifetime_ms"])
    run.check("pairing:responder_reproduces_response", B.accept_invitation(inv["text"], ia.identity_id) == resp["text"])
    pn = os.path.join(d, "negative_pairing.json")
    if os.path.exists(pn):
        for c in _load(d, "negative_pairing.json")["cases"]:
            try:
                A.complete_pairing(c["text"], _b(c["approve"]))
                run.check("pairing-negative:" + c["id"], False, reason="accepted")
            except E2EEError as e:
                run.check("pairing-negative:" + c["id"], True)
                run.cat(c["id"], c.get("expected_category"), e.category.value)
    r = A.complete_pairing(resp["text"], ib.identity_id)
    run.check("pairing:initiator_relationship_id", r.relationship_id == rel)

    engines = {"A": A, "B": B}
    for m in t["messages"]:
        snd, rcp = parties[m["sender"]], parties[m["recipient"]]
        inner = wire.message_payload(ctx, rel, snd[2].identity_id, rcp[2].identity_id, _b(m["message_id"]),
                                     _b(m["application_payload"]))
        mid = m["message_id"]
        run.check(f"msg {mid}:inner", inner.hex() == m["inner_message_cbor"])
        run.check(f"msg {mid}:sig_structure", wire.sig_structure(inner).hex() == m["sig_structure"])
        run.check(f"msg {mid}:signed", wire.sign1(inner, snd[1]).hex() == m["signed_message"])
        run.check(f"msg {mid}:outer_header", cbor.encode(wire.outer_header(rcp[2].identity_id)).hex() == m["outer_header_cbor"])
        run.check(f"msg {mid}:info", wire.hpke_info(rcp[2].identity_id).hex() == m["hpke_info"] and m["hpke_aad"] == "")
        env = _b(m["envelope"])
        run.check(f"msg {mid}:envelope", wire.encode_envelope(rcp[2].identity_id, _b(m["enc"]) + _b(m["ct"])) == env)
        res = engines[m["recipient"]].open(env)
        v = res.verified
        ok = v is not None
        run.check(f"msg {mid}:open", ok, outcome=str(res.outcome), category=str(res.category))
        if ok:
            run.check(f"msg {mid}:payload", v.payload.hex() == m["application_payload"])
            run.check(f"msg {mid}:digest", v.content_digest.hex() == m["replay_digest"])
            rk = m["replay_key"]
            run.check(f"msg {mid}:replay_key", tuple(x.hex() for x in v.replay_key) == (
                rk["local_identity_id"], rk["relationship_id"], rk["sender_identity_id"], rk["message_id"]))
    return A, B, rel


def _envelopes(run: _Run, fx: dict, engines: dict, rel: bytes) -> None:
    for s in fx["steps"]:
        eng = engines[s["receiver"]]
        if s.get("action") == "revoke":
            eng.revoke_relationship(rel)
            continue
        r = eng.open(_b(s["envelope"]))
        if r.verified is not None:
            a = eng.accept_verified(r.verified)
            outcome, cat = a.outcome, a.category
        else:
            outcome, cat = r.outcome, r.category
        run.check("envelope:" + s["id"], outcome == Outcome(s["expected_outcome"]),
                  expected=s["expected_outcome"], actual=outcome.value)
        run.cat(s["id"], s.get("expected_category"), cat.value if cat else None)


def _artifacts(run: _Run, fx: dict, engines: dict) -> None:
    eng = engines[fx.get("inspector", "B")]
    for c in fx["cases"]:
        try:
            eng.inspect_artifact(c["text"])
            valid, cat = True, None
        except E2EEError as e:
            valid, cat = False, e.category.value
        run.check("artifact:" + c["id"], valid == c["expected_valid"], expected=c["expected_valid"], actual=valid)
        run.cat(c["id"], c.get("expected_category"), cat)


def verify_directory(d: str) -> dict:
    run = _Run()
    try:
        if os.path.exists(os.path.join(d, "framing.json")):
            _framing(run, _load(d, "framing.json"))
        A, B, rel = _transcript(run, _load(d, "transcript.json"), d)
        engines = {"A": A, "B": B}
        if os.path.exists(os.path.join(d, "negative_artifacts.json")):
            _artifacts(run, _load(d, "negative_artifacts.json"), engines)
        if os.path.exists(os.path.join(d, "negative_envelopes.json")):
            _envelopes(run, _load(d, "negative_envelopes.json"), engines, rel)
    except (OSError, ValueError, KeyError, E2EEError) as e:
        run.failures.append({"check": "fixture-load", "error": type(e).__name__, "detail": str(e)[:200]})
    return {"format": FORMAT, "passed": run.passed, "failed": len(run.failures), "failures": run.failures,
            "category_mismatches": run.category_mismatches}
