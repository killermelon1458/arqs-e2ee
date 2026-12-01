"""``verify-vectors DIR``: check fixture files conforming to ``test-vectors/v1/SCHEMA.md``.

Recognised files: ``valid.json``, ``negative-artifacts.json``, ``negative-text.json``,
``negative-envelopes.json``, ``sequences.json``, ``key-validation.json`` (any subset).
Everything else in DIR (including ``cddl-instances/``) is reported in ``skipped``.

Only production code paths are used: receiver states are built through the real engine
(responder acceptance, initiator completion, revocation) on test stores with a manual
clock; envelopes are opened and accepted transactionally; artifacts are inspected and
accepted/completed; key-validation entries go through the exact section 5.1 predicates
used by identity import, HPKE ``enc`` handling and every signature verification.
The only test-only helpers are ``testing.engine_from_keys`` (load published test keys)
and ``testing.import_pending_invitation`` (insert a PENDING record for an invitation the
corpus signed).

Normative expectations (``expected.outcome``, ``expected.result``, key-validation
``expected``) must match exactly; ``category_hint`` mismatches are reported only.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import tempfile

from . import cbor, crypto, wire
from .api import E2EE
from .cbor import EMPTY_MAP
from .clock import ManualClock
from .errors import Category, E2EEError, Outcome
from .limits import Limits
from .store import InsecurePlaintextKeys, SqliteStore
from .testing import engine_from_keys, import_pending_invitation
from .text import decode_artifact, encode_artifact

RECOGNISED = ("valid.json", "negative-artifacts.json", "negative-text.json", "negative-envelopes.json",
              "sequences.json", "key-validation.json")
SCHEMAS = {n: "arqs-e2ee-v1/fixtures/1" for n in RECOGNISED}
SCHEMAS["key-validation.json"] = "arqs-e2ee-v1/key-validation/1"
NOW_MS = 1_800_000_000_000  # test clock for every receiver state
PENDING_CREATED_MS = NOW_MS - 60_000
PENDING_LIFETIME_MS = 24 * 3600 * 1000
KNOWN_STATES = frozenset({
    "B-fresh", "A-pending", "paired", "paired-plus-pending", "paired-revoked", "paired-revoked-plus-pending",
    "B-unpaired-pending", "C-fresh", "C-unpaired-pending", "B-two-relationships",
})
_ERRORS = (KeyError, ValueError, TypeError, IndexError, E2EEError)


class FixtureError(Exception):
    """The fixture itself cannot be processed (malformed/unsupported)."""


def _b(h: str) -> bytes:
    if not isinstance(h, str) or (h and not re.fullmatch(r"(?:[0-9a-f]{2})+", h)):
        raise FixtureError("value is not lowercase hex")
    return bytes.fromhex(h)


class _Run:
    def __init__(self) -> None:
        self.passed = 0
        self.failures: list[dict] = []
        self.hint_mismatches: list[dict] = []
        self.notes: list[str] = []

    def check(self, name: str, ok: bool, **info) -> bool:
        if ok:
            self.passed += 1
        else:
            self.failures.append({"check": name, **info})
        return bool(ok)

    def hint(self, name: str, hints, actual) -> None:  # noqa: ANN001
        if hints and actual is not None and actual not in hints:
            self.hint_mismatches.append({"case": name, "category_hint": list(hints), "actual": actual})


# --- receiver states -----------------------------------------------------------------

class Corpus:
    """``valid.json`` plus production-built receiver states."""

    def __init__(self, valid: dict) -> None:
        if valid.get("schema") != SCHEMAS["valid.json"]:
            raise FixtureError("valid.json: unsupported schema")
        self.v = valid
        self.ctx = valid["context"]
        self.ids = valid["identities"]

    def id_of(self, x: str) -> bytes:
        return _b(self.ids[x]["identity_id"])

    def engine(self, x: str, *, limits: Limits | None = None, store=None) -> E2EE:  # noqa: ANN001
        p = self.ids[x]
        return engine_from_keys(_b(p["x25519_private"]), _b(p["ed25519_private_seed"]), p.get("context", self.ctx),
                                clock=ManualClock(NOW_MS), limits=limits, store=store)

    @staticmethod
    def _pending(eng: E2EE, signed_hex: str) -> None:
        import_pending_invitation(eng, _b(signed_hex), created_ms=PENDING_CREATED_MS, lifetime_ms=PENDING_LIFETIME_MS)

    def _accept(self, eng: E2EE, inv: dict, initiator: str) -> bytes:
        return decode_artifact(eng.accept_invitation(encode_artifact(_b(inv["signed_bytes"])), self.id_of(initiator)))

    def build(self, state: str, receiver: str, *, limits: Limits | None = None, store=None) -> E2EE:  # noqa: ANN001
        if state not in KNOWN_STATES:
            raise FixtureError(f"unknown state {state!r}")
        v = self.v
        eng = self.engine(receiver, limits=limits, store=store)
        if state in ("B-fresh", "C-fresh"):
            return eng
        if state == "A-pending":
            if receiver != "A":
                raise FixtureError("A-pending requires receiver A")
            self._pending(eng, v["invitation"]["signed_bytes"])
            return eng
        if state in ("B-unpaired-pending", "C-unpaired-pending"):
            self._pending(eng, v["pending_invitations"][receiver]["signed_bytes"])
            return eng
        if state == "B-two-relationships":
            if receiver != "B":
                raise FixtureError("B-two-relationships requires receiver B")
            self._accept(eng, v["invitation"], "A")
            self._accept(eng, v["relationship_2"]["invitation"], v["relationship_2"]["initiator"])
            return eng
        # paired family, built through the production pairing operations
        if receiver == "B":
            self._accept(eng, v["invitation"], "A")
        elif receiver == "A":
            self._pending(eng, v["invitation"]["signed_bytes"])
            eng.complete_pairing(encode_artifact(_b(v["response"]["signed_bytes"])), self.id_of("B"))
        else:
            raise FixtureError(f"{state} requires receiver A or B")
        if state in ("paired-revoked", "paired-revoked-plus-pending"):
            eng.revoke_relationship(_b(v["relationship"]["relationship_id"]))
        if state in ("paired-plus-pending", "paired-revoked-plus-pending"):
            if receiver not in v["pending_invitations"]:
                raise FixtureError(f"{state}: no pending invitation for {receiver}")
            self._pending(eng, v["pending_invitations"][receiver]["signed_bytes"])
        return eng

    def resolve(self, ref: str):  # noqa: ANN201
        """Resolve ``valid.a.b[0].c`` against valid.json."""
        if not isinstance(ref, str) or not ref.startswith("valid."):
            raise FixtureError(f"unsupported input_ref {ref!r}")
        cur = self.v
        for name, idx in re.findall(r"([A-Za-z0-9_]+)(?:\[(\d+)\])?", ref[len("valid."):]):
            cur = cur[name]
            if idx:
                cur = cur[int(idx)]
        return cur


def _limits(case: dict) -> Limits | None:
    rl = case.get("receiver_limits")
    if not rl:
        return None
    unknown = set(rl) - {"max_payload_bytes"}
    if unknown:
        raise FixtureError(f"unsupported receiver_limits {sorted(unknown)}")
    return Limits(max_payload=int(rl["max_payload_bytes"]))


# --- operations ----------------------------------------------------------------------

def _open_accept(eng: E2EE, data: bytes) -> tuple[Outcome, Category | None]:
    """open + transactional acceptance (+ deferral custody for PAIRING_DEFERRED)."""
    r = eng.open(data)
    if r.verified is None:
        if r.outcome is Outcome.PAIRING_DEFERRED:
            d = eng.defer(data, r)  # the custody path must agree with the open classification
            return d.outcome, d.category
        return r.outcome, r.category
    a = eng.accept_verified(r.verified)
    return a.outcome, a.category


def _pairing_op(eng: E2EE, op: str, data: bytes, approve: bytes | None) -> tuple[bool, str | None, str | None, object]:
    """Strict inspection, then the stateful operation with explicit approval.

    Returns (inspect_ok, inspect_category, operation_category (None = success), result).
    Without ``approve`` the identity embedded in the artifact is approved; if strict
    inspection fails there is nothing to approve and the operation rejects.
    """
    try:
        text = encode_artifact(data)
    except E2EEError as e:  # over the 4,096-byte artifact bound: rejected before parsing
        return False, e.category.value, e.category.value, None
    try:
        ins = eng.inspect_artifact(text)
        ins_ok, ins_cat = True, None
        if ins.kind != ("invitation" if op == "accept-invitation" else "response"):
            ins_ok, ins_cat = False, Category.INVALID_ARTIFACT.value  # wrong artifact kind for the operation
    except E2EEError as e:
        ins, ins_ok, ins_cat = None, False, e.category.value
    if approve is None:
        if ins is None:
            return ins_ok, ins_cat, ins_cat, None
        approve = ins.identity_id
    try:
        if op == "accept-invitation":
            res = eng.accept_invitation(text, approve)
        else:
            res = eng.complete_pairing(text, approve)
        return ins_ok, ins_cat, None, res
    except E2EEError as e:
        return ins_ok, ins_cat, e.category.value, None


def _pairing_case(run: _Run, corpus: Corpus, c: dict) -> None:
    cid = c["id"]
    exp = c["expected"]
    want = exp["result"]
    eng = corpus.build(c["state"], c["receiver"], limits=_limits(c))
    ins_ok, ins_cat, cat, _res = _pairing_op(eng, c["operation"], _b(c["input_hex"]), None)
    got = "accept" if cat is None else "reject"
    run.check(cid, got == want, expected=want, actual=got, category=cat)
    if want == "reject":
        run.hint(cid, exp.get("category_hint"), cat)
        if exp.get("rejected_by") is None:
            if exp.get("stage") == "pairing" and ins_ok:
                # needs local pairing state that read-only inspection does not consult (PY-F23)
                run.notes.append(f"{cid}: stage=pairing without rejected_by; strict inspection accepted (PY-F23)")
            elif exp.get("stage") != "pairing":
                run.check(f"{cid}:inspect-rejects", not ins_ok, expected="reject", actual="accept")
    elif want == "accept":
        run.check(f"{cid}:inspect-accepts", ins_ok, category=ins_cat)


def _text_case(run: _Run, corpus: Corpus, c: dict) -> None:
    cid = c["id"]
    exp = c["expected"]
    eng = corpus.build(c["state"], c["receiver"])
    data = None
    try:
        data = decode_artifact(c["input_text"])
        eng.inspect_artifact(encode_artifact(data))  # decoded bytes must also be a valid artifact
        got, cat = "accept", None
    except E2EEError as e:
        got, cat = "reject", e.category.value
    want = exp["result"]
    if want == "implementation-defined":
        allowed = exp.get("allowed", [])
        run.check(cid, got in allowed, allowed=allowed, actual=got)
        if got == "accept" and "if_accept_bytes_hex" in exp:
            run.check(f"{cid}:accepted-bytes", data == _b(exp["if_accept_bytes_hex"]))
        if got == "accept":
            run.notes.append(f"{cid}: implementation-defined, accepted")
    else:
        run.check(cid, got == want, expected=want, actual=got, category=cat)
        if want == "accept" and got == "accept" and "if_accept_bytes_hex" in exp:
            run.check(f"{cid}:accepted-bytes", data == _b(exp["if_accept_bytes_hex"]))
    if got == "reject":
        run.hint(cid, exp.get("category_hint"), cat)


def _envelope_case(run: _Run, corpus: Corpus, c: dict) -> None:
    cid = c["id"]
    exp = c["expected"]
    eng = corpus.build(c["state"], c["receiver"], limits=_limits(c))
    outcome, cat = _open_accept(eng, _b(c["input_hex"]))
    run.check(cid, outcome.value == exp["outcome"], expected=exp["outcome"], actual=outcome.value,
              category=cat.value if cat else None)
    if outcome not in (Outcome.ACCEPTED, Outcome.DUPLICATE):
        run.hint(cid, exp.get("category_hint"), cat.value if cat else None)


def _sequence(run: _Run, corpus: Corpus, s: dict, tmp: str) -> None:
    """Steps run in order against one persistent SQLite store per receiver; the engine is
    reloaded from disk before every step."""
    sid = s["id"]
    stores: dict[str, str] = {}

    def engine_for(x: str) -> E2EE:
        if x not in stores:
            path = os.path.join(tmp, f"{re.sub(r'[^A-Za-z0-9_-]', '_', sid)}-{x}.sqlite3")
            st = SqliteStore(path, key_protector=InsecurePlaintextKeys(), create=True)
            corpus.build(s["state"], x, store=st)
            st.close()
            stores[x] = path
        return E2EE.load(SqliteStore(stores[x], key_protector=InsecurePlaintextKeys()), clock=ManualClock(NOW_MS))

    for i, step in enumerate(s["steps"]):
        name = f"{sid}[{i}]:{step['operation']}"
        exp = step["expected"]
        eng = engine_for(step["receiver"])
        try:
            val = corpus.resolve(step["input_ref"])
            op = step["operation"]
            if op == "open-envelope":
                outcome, cat = _open_accept(eng, _b(val))
                run.check(name, outcome.value == exp["outcome"], expected=exp["outcome"], actual=outcome.value,
                          category=cat.value if cat else None)
                if outcome not in (Outcome.ACCEPTED, Outcome.DUPLICATE):
                    run.hint(name, exp.get("category_hint"), cat.value if cat else None)
            elif op == "revoke":
                try:
                    eng.revoke_relationship(_b(val))
                    got, cat = "ok", None
                except E2EEError as e:
                    got, cat = "reject", e.category.value
                run.check(name, got == exp["result"], expected=exp["result"], actual=got, category=cat)
            elif op in ("accept-invitation", "complete-pairing"):
                approve = _b(corpus.resolve(step["approve"])) if "approve" in step else None
                _io, _ic, cat, res = _pairing_op(eng, op, _b(val), approve)
                got = "ok" if cat is None else "reject"
                run.check(name, got == exp["result"], expected=exp["result"], actual=got, category=cat)
                if got == "reject":
                    run.hint(name, exp.get("category_hint"), cat)
                if got == "ok" and "response_ref" in exp:
                    run.check(f"{name}:response-bytes",
                              decode_artifact(res) == _b(corpus.resolve(exp["response_ref"])))
                if got == "ok" and "relationship_id_ref" in exp:
                    run.check(f"{name}:relationship-id",
                              res.relationship_id == _b(corpus.resolve(exp["relationship_id_ref"])))
            else:
                raise FixtureError(f"unsupported operation {op!r}")
        finally:
            eng._store.close()  # noqa: SLF001


# --- valid.json derivations ---------------------------------------------------------

def _signed_object(run: _Run, name: str, so: dict, signer_seed: bytes, signer_pub: bytes) -> None:
    payload = _b(so["payload_cbor"])
    run.check(f"{name}:protected", so["protected"] == wire.PROTECTED.hex())
    run.check(f"{name}:unprotected", so["unprotected"] == cbor.encode(EMPTY_MAP).hex())
    run.check(f"{name}:external_aad", so["external_aad"] == "")
    sigs = wire.sig_structure(payload)
    run.check(f"{name}:sig_structure", sigs.hex() == so["sig_structure"])
    sig = crypto.SigningKey(signer_seed).sign(sigs)
    run.check(f"{name}:signature", sig.hex() == so["signature"])  # Ed25519 is deterministic
    run.check(f"{name}:signature-verifies", crypto.ed25519_verify(signer_pub, sigs, _b(so["signature"])))
    signed = wire.encode_sign1(payload, sig)
    run.check(f"{name}:signed_bytes", signed.hex() == so["signed_bytes"])
    run.check(f"{name}:sha256", crypto.sha256(signed).hex() == so["sha256"])


def _artifact(run: _Run, corpus: Corpus, name: str, so: dict, signer: str, kind: type):  # noqa: ANN202
    p = corpus.ids[signer]
    _signed_object(run, name, so, _b(p["ed25519_private_seed"]), _b(p["ed25519_public"]))
    obj = wire.parse_pairing_artifact(_b(so["signed_bytes"]))
    run.check(f"{name}:parses", isinstance(obj, kind) and obj.identity.identity_id == corpus.id_of(signer)
              and obj.context == corpus.ctx)
    if "text" in so:
        run.check(f"{name}:text", encode_artifact(_b(so["signed_bytes"])) == so["text"]
                  and decode_artifact(so["text"]).hex() == so["signed_bytes"])
    return obj


def _valid(run: _Run, corpus: Corpus) -> None:
    v = corpus.v
    run.check("context", wire.validate_context(v["context"]) == v["context"])
    idents = {}
    for x, p in v["identities"].items():
        kem = crypto.KemPrivateKey(_b(p["x25519_private"]))
        sk = crypto.SigningKey(_b(p["ed25519_private_seed"]))
        ident = wire.Identity(kem.public, sk.public)
        ident.validate()
        idents[x] = ident
        run.check(f"identities.{x}:x25519_public", kem.public.hex() == p["x25519_public"])
        run.check(f"identities.{x}:ed25519_public", sk.public.hex() == p["ed25519_public"])
        run.check(f"identities.{x}:identity_cbor", cbor.encode(ident.value()).hex() == p["identity_cbor"])
        run.check(f"identities.{x}:identity_hash_input",
                  cbor.encode([wire.D_IDENTITY, 1, ident.value()]).hex() == p["identity_hash_input"])
        run.check(f"identities.{x}:identity_id", ident.identity_id.hex() == p["identity_id"])
    fc = v["framing_checks"]
    run.check("framing:protected_header_cbor", cbor.encode({1: -19}).hex() == fc["protected_header_cbor"])
    run.check("framing:protected_as_bstr", cbor.encode(wire.PROTECTED).hex() == fc["protected_as_bstr"])
    run.check("framing:empty_external_aad", cbor.encode(b"").hex() == fc["empty_external_aad"])
    run.check("framing:empty_unprotected_map", cbor.encode(EMPTY_MAP).hex() == fc["empty_unprotected_map"])
    run.check("framing:tag18_array4_prefix",
              wire.encode_sign1(b"", b"\x00" * 64)[:2].hex() == fc["tag18_array4_prefix"])
    run.check("framing:sig_structure_synthetic", wire.sig_structure(b"\x00").hex() == fc["sig_structure_synthetic"])

    inv_so, resp_so = v["invitation"], v["response"]
    ini, rsp = inv_so.get("initiator", "A"), resp_so.get("responder", "B")
    inv = _artifact(run, corpus, "invitation", inv_so, ini, wire.Invitation)
    run.check("invitation:payload-derivation", wire.invitation_payload(
        _b(inv_so["invitation_id"]), corpus.ctx, idents[ini]).hex() == inv_so["payload_cbor"])
    run.check("invitation:invitation_hash", inv.invitation_hash.hex() == inv_so["invitation_hash"] == inv_so["sha256"])
    resp = _artifact(run, corpus, "response", resp_so, rsp, wire.Response)
    run.check("response:payload-derivation", wire.response_payload(
        _b(resp_so["invitation_id"]), _b(resp_so["invitation_hash"]), corpus.ctx, idents[rsp]).hex()
        == resp_so["payload_cbor"])
    run.check("response:binds-invitation", resp.invitation_hash == inv.invitation_hash
              and resp.invitation_id == inv.invitation_id)
    run.check("response:response_hash", resp.response_hash.hex() == resp_so["response_hash"] == resp_so["sha256"])
    rel = v["relationship"]
    run.check("relationship:hash_input", cbor.encode([wire.D_RELATIONSHIP, 1, inv.invitation_hash,
                                                      resp.response_hash]).hex() == rel["hash_input"])
    rel_id = wire.relationship_id(inv.signed_bytes, resp.signed_bytes)
    run.check("relationship:relationship_id", rel_id.hex() == rel["relationship_id"])
    run.check("relationship:profile", rel.get("profile", wire.PROFILE) == wire.PROFILE)

    r2 = v["relationship_2"]
    i2 = _artifact(run, corpus, "relationship_2.invitation", r2["invitation"], r2["initiator"], wire.Invitation)
    p2 = _artifact(run, corpus, "relationship_2.response", r2["response"], r2["responder"], wire.Response)
    run.check("relationship_2:relationship_id",
              wire.relationship_id(i2.signed_bytes, p2.signed_bytes).hex() == r2["relationship_id"])
    for x, so in v["pending_invitations"].items():
        _artifact(run, corpus, f"pending_invitations.{x}", so, x, wire.Invitation)
    for name, so in v.get("extra_artifacts", {}).items():
        a = _artifact(run, corpus, f"extra_artifacts.{name}", so, so["responder"], wire.Response)
        run.check(f"extra_artifacts.{name}:binds-invitation", a.invitation_hash == inv.invitation_hash)

    # production pairing reproduces the transcript (deterministic Ed25519)
    b = corpus.engine(rsp)
    resp_text = b.accept_invitation(inv_so["text"], corpus.id_of(ini))
    run.check("pairing:responder-response-bytes", decode_artifact(resp_text) == resp.signed_bytes)
    a = corpus.build("A-pending", ini)
    pr = a.complete_pairing(resp_so["text"], corpus.id_of(rsp))
    run.check("pairing:initiator-relationship-id", pr.relationship_id == rel_id)
    run.check("pairing:responder-relationship", [p.relationship_id for p in b.list_peers()] == [rel_id])

    msgs = [(f"messages[{i}]", m) for i, m in enumerate(v["messages"])]
    msgs += [(f"extra_messages.{k}", m) for k, m in v.get("extra_messages", {}).items()]
    for name, m in msgs:
        try:
            _message(run, corpus, name, m)
        except _ERRORS as e:
            run.failures.append({"check": name, "error": type(e).__name__, "detail": str(e)[:200]})


def _message(run: _Run, corpus: Corpus, name: str, m: dict) -> None:
    snd, rcp = m["sender"], m["recipient"]
    sid, rid = corpus.id_of(snd), corpus.id_of(rcp)
    rel = _b(m["relationship_id"])
    inner = wire.message_payload(corpus.ctx, rel, sid, rid, _b(m["message_id"]), _b(m["application_payload"]))
    run.check(f"{name}:inner_message_cbor", inner.hex() == m["inner_message_cbor"])
    so = m["signed_message"]
    run.check(f"{name}:payload_cbor", so["payload_cbor"] == m["inner_message_cbor"])
    p = corpus.ids[snd]
    _signed_object(run, f"{name}.signed_message", so, _b(p["ed25519_private_seed"]), _b(p["ed25519_public"]))
    run.check(f"{name}:outer_header_cbor", cbor.encode(wire.outer_header(rid)).hex() == m["outer_header_cbor"])
    run.check(f"{name}:hpke_info", wire.hpke_info(rid).hex() == m["hpke_info"])
    run.check(f"{name}:hpke_aad", m["hpke_aad"] == "")
    run.check(f"{name}:hpke_suite", m["hpke_suite"] == {"mode": 0, "kem_id": 0x20, "kdf_id": 1, "aead_id": 2})
    run.check(f"{name}:hpke_pk_e",
              crypto.KemPrivateKey(_b(m["hpke_sk_e"])).public.hex() == m["hpke_pk_e"] == m["enc"])
    enc_ct = _b(m["enc"]) + _b(m["ct"])
    run.check(f"{name}:enc_and_ct", enc_ct.hex() == m["enc_and_ct"])
    env = wire.encode_envelope(rid, enc_ct)
    run.check(f"{name}:envelope", env.hex() == m["envelope"])
    run.check(f"{name}:envelope_sha256", crypto.sha256(env).hex() == m["envelope_sha256"])
    rk = crypto.KemPrivateKey(_b(corpus.ids[rcp]["x25519_private"]))
    run.check(f"{name}:hpke-decrypts", crypto.hpke_open(rk, wire.hpke_info(rid), enc_ct).hex() == so["signed_bytes"])
    run.check(f"{name}:replay_digest", crypto.sha256(inner).hex() == m["replay_digest"])
    # open + accept in production at the recipient, in a fresh state holding the relationship
    state = "paired" if rel.hex() == corpus.v["relationship"]["relationship_id"] else "B-two-relationships"
    eng = corpus.build(state, rcp)
    r = eng.open(env)
    v = r.verified
    if not run.check(f"{name}:open", v is not None, outcome=str(r.outcome), category=str(r.category)):
        return
    run.check(f"{name}:payload", v.payload.hex() == m["application_payload"])
    run.check(f"{name}:content_digest", v.content_digest.hex() == m["replay_digest"])
    rkey = m["replay_key"]
    run.check(f"{name}:replay_key", tuple(x.hex() for x in v.replay_key) == (
        rkey["local_identity_id"], rkey["relationship_id"], rkey["sender_identity_id"], rkey["message_id"]))
    run.check(f"{name}:accept", eng.accept_verified(v).outcome is Outcome.ACCEPTED)


# --- key validation (section 5.1) ---------------------------------------------------

_KV_KEM = crypto.KemPrivateKey(crypto.sha256(b"arqs-e2ee python verify-vectors PUBLIC TEST-ONLY enc receiver"))
_KV_INFO = wire.hpke_info(b"\x00" * 32)
_KV_ED = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")  # RFC 8032 7.1 test 1
_KV_X = _KV_KEM.public


def x25519_identity_import_ok(pub: bytes) -> bool:
    """Identity import path (``wire.Identity.validate``, as called by artifact parsing)."""
    try:
        wire.Identity(pub, _KV_ED).validate()
        return True
    except E2EEError as e:
        if e.category is not Category.INVALID_KEY:
            raise
        return False


def x25519_enc_ok(enc: bytes) -> bool:
    """HPKE receive path: ``crypto.hpke_open`` with ``enc`` and a garbage ciphertext.
    INVALID_KEY = rejected before HPKE; DECRYPTION_FAILED = ``enc`` accepted (AEAD fails)."""
    try:
        crypto.hpke_open(_KV_KEM, _KV_INFO, enc + b"\x00" * 32)
    except E2EEError as e:
        if e.category is Category.INVALID_KEY:
            return False
        if e.category is Category.DECRYPTION_FAILED:
            return True
        raise
    raise AssertionError("garbage ciphertext decrypted")


def ed25519_identity_import_ok(pub: bytes) -> bool:
    try:
        wire.Identity(_KV_X, pub).validate()
        return True
    except E2EEError as e:
        if e.category is not Category.INVALID_KEY:
            raise
        return False


def wycheproof_ed25519_index(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        w = json.load(f)
    out = {}
    for g in w["testGroups"]:
        pk = (g.get("publicKey") or g.get("key") or {}).get("pk")
        for t in g["tests"]:
            out[t["tcId"]] = (pk, t["msg"], t["sig"])
    return out


def _key_validation(run: _Run, kv: dict, d: str) -> None:
    for e in kv["x25519_public"]:
        want = e["expected"] == "accept"
        pub = _b(e["public"])
        run.check(f"x25519:{e['id']}:identity-import", x25519_identity_import_ok(pub) == want, expected=e["expected"])
        run.check(f"x25519:{e['id']}:hpke-enc", x25519_enc_ok(pub) == want, expected=e["expected"])
    for e in kv["ed25519_public"]:
        want = e["expected"] == "accept"
        run.check(f"ed25519-pk:{e['id']}:identity-import", ed25519_identity_import_ok(_b(e["public"])) == want,
                  expected=e["expected"])
    for e in kv["ed25519_signature"]:
        want = e["expected"] == "accept"
        got = crypto.ed25519_verify(_b(e["public"]), _b(e["message"]), _b(e["signature"]))
        run.check(f"ed25519-sig:{e['id']}", got == want, expected=e["expected"])
    cr = kv.get("cross_reference", {})
    for e in cr.get("wycheproof_x25519", []):
        want = e["v1_expected"] == "accept"
        pub = _b(e["public"])
        run.check(f"xref:wycheproof_x25519:{e['tcId']}",
                  x25519_identity_import_ok(pub) == want and x25519_enc_ok(pub) == want, expected=e["v1_expected"])
    for e in cr.get("ed25519_speccheck", []):
        want = e["v1_expected"] == "accept"
        got = crypto.ed25519_verify(_b(e["public"]), _b(e["message"]), _b(e["signature"]))
        run.check(f"xref:speccheck:{e['case']}", got == want, expected=e["v1_expected"])
    wy = cr.get("wycheproof_ed25519", [])
    if wy:
        p = os.path.join(d, "..", "external", "wycheproof", "ed25519_test.json")
        if not os.path.isfile(p):
            run.notes.append(f"key-validation: {len(wy)} wycheproof_ed25519 cross-references carry no message/"
                             "signature and ../external/wycheproof/ed25519_test.json is absent; not executed")
            return
        ext = wycheproof_ed25519_index(p)
        for e in wy:
            t = ext.get(e["tcId"])
            if not run.check(f"xref:wycheproof_ed25519:{e['tcId']}:present", t is not None and t[0] == e["public"]):
                continue
            want = e["v1_expected"] == "accept"
            try:
                got = crypto.ed25519_verify(_b(t[0]), _b(t[1]), _b(t[2]))
            except FixtureError:
                got = False  # odd-length / non-hex signature field: not a 64-byte signature
            run.check(f"xref:wycheproof_ed25519:{e['tcId']}", got == want, expected=e["v1_expected"])


# --- driver --------------------------------------------------------------------------

def _load(d: str, name: str) -> dict:
    with open(os.path.join(d, name), "r", encoding="utf-8") as f:
        obj = json.load(f)
    if obj.get("schema") != SCHEMAS[name]:
        raise FixtureError(f"{name}: unsupported schema {obj.get('schema')!r}")
    return obj


def _fail(run: _Run, check: str, e: BaseException) -> None:
    run.failures.append({"check": check, "error": type(e).__name__, "detail": str(e)[:200]})


def _cases(run: _Run, corpus: Corpus | None, name: str, obj: dict) -> None:
    for c in obj["cases"]:
        op = c.get("operation")
        try:
            if corpus is None:
                raise FixtureError("valid.json is required for receiver states")
            if op == "decode-artifact-text":
                _text_case(run, corpus, c)
            elif op in ("accept-invitation", "complete-pairing"):
                _pairing_case(run, corpus, c)
            elif op == "open-envelope":
                _envelope_case(run, corpus, c)
            else:
                raise FixtureError(f"unsupported operation {op!r}")
        except (FixtureError, *_ERRORS) as e:
            _fail(run, f"{name}:{c.get('id')}", e)


def verify_directory(d: str) -> dict:
    run = _Run()
    present = sorted(os.listdir(d))
    files = [n for n in RECOGNISED if n in present]
    skipped = [n for n in present if n not in RECOGNISED]
    corpus = None
    if "valid.json" in files:
        try:
            corpus = Corpus(_load(d, "valid.json"))
            _valid(run, corpus)
        except (FixtureError, OSError, *_ERRORS) as e:
            _fail(run, "valid.json", e)
    for name in ("negative-artifacts.json", "negative-text.json", "negative-envelopes.json"):
        if name in files:
            try:
                _cases(run, corpus, name, _load(d, name))
            except (FixtureError, OSError, *_ERRORS) as e:
                _fail(run, name, e)
    if "sequences.json" in files:
        tmp = tempfile.mkdtemp(prefix="arqs-e2ee-vectors-")
        try:
            for s in _load(d, "sequences.json")["sequences"]:
                try:
                    if corpus is None:
                        raise FixtureError("valid.json is required for sequences")
                    _sequence(run, corpus, s, tmp)
                except (FixtureError, *_ERRORS) as e:
                    _fail(run, f"sequences:{s.get('id')}", e)
        except (FixtureError, OSError, *_ERRORS) as e:
            _fail(run, "sequences.json", e)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    if "key-validation.json" in files:
        try:
            _key_validation(run, _load(d, "key-validation.json"), d)
        except (FixtureError, OSError, *_ERRORS) as e:
            _fail(run, "key-validation.json", e)
    return {"passed": run.passed, "failed": len(run.failures), "files": files, "skipped": skipped,
            "failures": run.failures, "category_hint_mismatches": run.hint_mismatches, "notes": run.notes}
