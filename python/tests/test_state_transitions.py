"""Runs the shared state-transition scenarios (test-vectors/v1/state-transitions.json).

The same file is executed by kotlin ``StateTransitionFixturesTest``. Actors are fresh identities;
expectations come from the cited specification sections (see the file's ``conventions``).
"""
import json
import os

import pytest

from arqs_e2ee import E2EE, E2EEError, InMemoryTestStore, Limits, ManualClock, Outcome, crypto, wire
from arqs_e2ee.text import decode_artifact, encode_artifact
from conftest import CTX

FIXTURE = os.path.join(os.path.dirname(__file__), "..", "..", "test-vectors", "v1", "state-transitions.json")
DOC = json.load(open(FIXTURE, encoding="utf-8"))
T0, MONO0 = 1_800_000_000_000, 1_000_000_000


class Actor:
    def __init__(self, spec, config):
        name = spec if isinstance(spec, str) else spec["name"]
        require = None if isinstance(spec, str) else spec.get("require")
        cfg = config.get(name, {})
        self.limits = Limits(deferral_residence_ms=cfg["deferral_residence_ms"]) if "deferral_residence_ms" in cfg else None
        while True:
            self.clock = ManualClock(T0, monotonic_domain="boot-1", monotonic_ns=MONO0)
            self.e = E2EE.initialize(InMemoryTestStore(), CTX, clock=self.clock, limits=self.limits)
            if require is None:
                break
            assert require == "ed25519-public-valid-as-x25519", require
            if crypto.x25519_public_ok(self.e._ident.ed25519_public):
                break

    def restart(self, domain):
        self.clock._domain = domain
        self.clock._mono = MONO0
        self.e = E2EE.load(self.e._store, clock=self.clock, limits=self.limits)


class Run:
    def __init__(self, sc):
        self.sc = sc
        self.actors = {}
        for spec in sc["actors"]:
            a = Actor(spec, sc.get("config", {}))
            self.actors[spec if isinstance(spec, str) else spec["name"]] = a
        self.inv, self.resp, self.rel, self.msg = {}, {}, {"#unknown": b"\x00" * 32}, {}

    def e(self, name):
        return self.actors[name].e

    def bind_rel(self, alias, rid):
        if alias is None:
            return
        if alias in self.rel:
            assert self.rel[alias] == rid, f"relationship alias {alias} changed"
        self.rel[alias] = rid

    # ---- operations: each returns a dict of observed values ----
    def op_invite(self, s):
        e = self.e(s["actor"])
        text = e.create_invitation(s.get("lifetime_ms"))
        if "as" in s:
            self.inv[s["as"]] = (s["actor"], text, e.inspect_artifact(text).invitation_id)
        return {}

    def op_accept(self, s):
        owner, text, _ = self.inv[s["invitation"]]
        e = self.e(s["actor"])
        out = e.accept_invitation(text, self.e(owner).identity_id, self.rel[s["replace"]] if "replace" in s else None)
        self.resp[s["as"]] = out
        peer = self.e(owner).identity_id
        (rid,) = [p.relationship_id for p in e.list_peers() if p.peer_identity_id == peer and p.state == "ACTIVE"]
        self.bind_rel(s.get("rel"), rid)
        return {}

    def op_complete(self, s):
        e = self.e(s["actor"])
        text = self.resp[s["response"]]
        r = e.complete_pairing(text, e.inspect_artifact(text).identity_id,
                               self.rel[s["replace"]] if "replace" in s else None)
        self.bind_rel(s.get("rel"), r.relationship_id)
        return {}

    def op_pair(self, s):
        self.op_invite({"actor": s["initiator"], "as": "#pair"})
        self.op_accept({"actor": s["responder"], "invitation": "#pair", "as": "#pair"})
        self.op_complete({"actor": s["initiator"], "response": "#pair", "rel": s["as"]})
        return {}

    def op_craft_response(self, s):
        owner, text, _ = self.inv[s["invitation"]]
        enc = self.e(s["encryption_key_of"])._ident
        x = enc.ed25519_public if s.get("key_type") == "ed25519" else enc.x25519_public
        signer = self.e(s["signing_key_of"])._sig
        pi = wire.parse_pairing_artifact(decode_artifact(text))
        ident = wire.Identity(x, signer.public)
        self.resp[s["as"]] = encode_artifact(wire.sign1(
            wire.response_payload(pi.invitation_id, pi.invitation_hash, CTX, ident), signer))
        return {}

    def op_forge_message(self, s):
        snd, rcp = self.e(s["from"]), self.e(s["to"])
        inner = wire.message_payload(CTX, os.urandom(32), snd.identity_id, rcp.identity_id, os.urandom(16), b"spoof")
        signed = wire.sign1(inner, snd._sig)
        self.msg[s["as"]] = wire.encode_envelope(
            rcp.identity_id, crypto.hpke_seal(rcp._ident.x25519_public, wire.hpke_info(rcp.identity_id), signed))
        return {}

    def op_seal(self, s):
        env = self.e(s["actor"]).seal(self.rel[s["rel"]], b"payload").envelope
        if "as" in s:
            self.msg[s["as"]] = env
        return {}

    def op_receive(self, s):
        e = self.e(s["actor"])
        env = self.msg[s["message"]]
        r = e.open(env)
        if r.verified is not None:
            a = e.accept_verified(r.verified)
            return {"outcome": a.outcome.value, "category": a.category and a.category.value}
        if s.get("defer") and r.outcome is Outcome.PAIRING_DEFERRED:
            d = e.defer(env, r)
            out = {"outcome": d.outcome.value, "category": d.category and d.category.value}
            if d.outcome is Outcome.PAIRING_DEFERRED:
                out["stored"] = "new" if d.newly_stored else "existing"
            return out
        return {"outcome": r.outcome.value, "category": r.category and r.category.value}

    def op_reprocess(self, s):
        e = self.e(s["actor"])
        outcomes = []
        for item in e.reprocess_deferred():
            if item.result.verified is not None:
                a = e.accept_verified(item.result.verified)
                if a.outcome in (Outcome.ACCEPTED, Outcome.DUPLICATE):
                    e.release_deferred(item.digest)
                outcomes.append(a.outcome.value)
            else:
                outcomes.append(item.result.outcome.value)
        return {"outcomes": sorted(outcomes)}

    def op_deferred(self, s):
        e = self.e(s["actor"])
        e.sweep_deferred()
        return {"count": sum(1 for _d, terminal, _f in e.deferred_entries() if not terminal)}

    def op_revoke(self, s):
        self.e(s["actor"]).revoke_relationship(self.rel[s["rel"]])
        return {}

    def op_relationships(self, s):
        peers = {p.relationship_id: p.state for p in self.e(s["actor"]).list_peers()}
        names = {v: k for k, v in self.rel.items()}
        return {"states": {names.get(rid, rid.hex()): st for rid, st in peers.items()},
                "active_count": sum(1 for st in peers.values() if st == "ACTIVE")}

    def op_invitation(self, s):
        _owner, _text, iid = self.inv[s["invitation"]]
        (info,) = [i for i in self.e(s["actor"]).list_invitations() if i.invitation_id == iid]
        return {"state": info.state}

    def op_cancel(self, s):
        self.e(s["actor"]).cancel_invitation(self.inv[s["invitation"]][2])
        return {}

    def op_clock_unreliable(self, s):
        self.e(s["actor"]).report_clock_unreliable()
        return {}

    def op_clock_ack(self, s):
        self.e(s["actor"]).acknowledge_clock_correction()
        return {}

    def clocks(self, s):
        return [self.actors[n].clock for n in s.get("actors", self.actors)]

    def op_advance(self, s):
        for c in self.clocks(s):
            c.advance(s["ms"])
        return {}

    def op_wall(self, s):
        for c in self.clocks(s):
            c.advance(s["ms"], monotonic=False)
        return {}

    def op_mono(self, s):
        for c in self.clocks(s):
            c.advance_monotonic(s["ms"])
        return {}

    def op_restart(self, s):
        self.actors[s["actor"]].restart(s["domain"])
        return {}


def check(step, i, observed, error):
    exp = step.get("expect", {})
    where = f"step {i} {step['op']}"
    want_ok = exp.get("ok", True)
    if error is not None:
        assert not want_ok, f"{where}: unexpected error {error.category.value}: {error}"
        assert error.category.value in exp["category"], f"{where}: category {error.category.value} not in {exp['category']}"
        return
    assert want_ok, f"{where}: expected failure {exp.get('category')}, operation succeeded"
    for k, v in exp.items():
        if k in ("ok",):
            continue
        if k == "category":
            assert observed.get("category") in v, f"{where}: category {observed.get('category')} not in {v}"
        elif k == "states":
            got = observed["states"]
            for alias, st in v.items():
                assert got.get(alias) == st, f"{where}: {alias} is {got.get(alias)}, expected {st}"
        elif k == "outcomes":
            assert observed["outcomes"] == sorted(v), f"{where}: outcomes {observed['outcomes']} != {sorted(v)}"
        else:
            assert observed.get(k) == v, f"{where}: {k} = {observed.get(k)!r}, expected {v!r}"


@pytest.mark.parametrize("sc", DOC["scenarios"], ids=[s["id"] for s in DOC["scenarios"]])
def test_state_transition_scenario(sc):
    run = Run(sc)
    for i, step in enumerate(sc["steps"]):
        fn = getattr(run, "op_" + step["op"].replace("-", "_"))
        error, observed = None, {}
        try:
            observed = fn(step)
        except E2EEError as e:
            error = e
        check(step, i, observed, error)


def test_fixture_header():
    assert DOC["schema"] == "arqs-e2ee-v1/state-transitions/1"
    assert len({s["id"] for s in DOC["scenarios"]}) == len(DOC["scenarios"])
