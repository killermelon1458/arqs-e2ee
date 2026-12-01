"""K-07 (Draft Revision 4, section 6.4 "Explicit relationship replacement").

An application may explicitly name an existing ACTIVE relationship to be replaced by a newly paired,
different peer identity. Replacement is never inferred; the new identity completes the full pairing
procedure; the old relationship is revoked atomically with the new one's creation; failure leaves the
old relationship ACTIVE; no security state is transferred.
"""
import pytest

from arqs_e2ee import Category, E2EEError, Outcome, crypto, wire
from arqs_e2ee.text import decode_artifact, encode_artifact
from conftest import CTX, pair


def cat(fn, *a, **k):
    with pytest.raises(E2EEError) as ei:
        fn(*a, **k)
    return ei.value.category


def states(e):
    return {p.relationship_id: p.state for p in e.list_peers()}


def send(snd, rcp, rel):
    env = snd.seal(rel, b"hi").envelope
    r = rcp.open(env)
    assert r.verified is not None, r
    assert rcp.accept_verified(r.verified).outcome is Outcome.ACCEPTED
    return env


def crafted_response(a, x_public, sig):
    """A response to a fresh invitation of `a`, signed by `sig`, carrying encryption key `x_public`."""
    ident = wire.Identity(x_public, sig.public)
    pi = wire.parse_pairing_artifact(decode_artifact(a.create_invitation()))
    return ident.identity_id, encode_artifact(wire.sign1(wire.response_payload(pi.invitation_id, pi.invitation_hash,
                                                                                  CTX, ident), sig))


def test_initiator_replaces_with_different_identity(mk):
    a, b, b2 = mk(), mk(), mk()
    old = pair(a, b)
    old_env = send(b, a, old)
    resp = b2.accept_invitation(a.create_invitation(), a.identity_id)
    r = a.complete_pairing(resp, b2.identity_id, old)
    assert r.replaced_relationship_id == old and r.relationship_id != old
    assert states(a) == {old: "REVOKED", r.relationship_id: "ACTIVE"}
    # terminal tombstone: no sealing, no acceptance (including re-delivery of old traffic)
    assert cat(a.seal, old, b"x") == Category.PEER_REVOKED
    assert a.open(old_env).outcome is Outcome.PERMANENT_REJECT
    assert a.open(b.seal(old, b"x").envelope).outcome is Outcome.PERMANENT_REJECT
    # the new relationship starts with fresh state and works in both directions
    send(b2, a, r.relationship_id)
    send(a, b2, r.relationship_id)
    # idempotent retry does not revive or re-revoke
    assert a.complete_pairing(resp, b2.identity_id, old).relationship_id == r.relationship_id
    assert states(a)[old] == "REVOKED"


def test_responder_replaces_with_different_identity(mk):
    a, b, a2 = mk(), mk(), mk()
    old = pair(a, b)
    resp = b.accept_invitation(a2.create_invitation(), a2.identity_id, old)
    new = a2.complete_pairing(resp, b.identity_id).relationship_id
    assert states(b) == {old: "REVOKED", new: "ACTIVE"}
    send(a2, b, new)
    assert b.open(a.seal(old, b"x").envelope).outcome is Outcome.PERMANENT_REJECT


def test_replacement_is_never_inferred(mk):
    a, b, b2 = mk(), mk(), mk()
    old = pair(a, b)
    resp = b2.accept_invitation(a.create_invitation(), a.identity_id)
    new = a.complete_pairing(resp, b2.identity_id).relationship_id
    assert states(a) == {old: "ACTIVE", new: "ACTIVE"}


def test_designation_must_name_active_relationship(mk):
    a, b, c, b2 = mk(), mk(), mk(), mk()
    old, other = pair(a, b), pair(a, c)
    resp = b2.accept_invitation(a.create_invitation(), a.identity_id)
    assert cat(a.complete_pairing, resp, b2.identity_id, b"\x00" * 32) == Category.APPROVAL_MISMATCH
    a.revoke_relationship(other)
    assert cat(a.complete_pairing, resp, b2.identity_id, other) == Category.APPROVAL_MISMATCH
    assert states(a) == {old: "ACTIVE", other: "REVOKED"}
    # two replacements racing for the same old relationship: the second approval is stale
    b3 = mk()
    resp3 = b3.accept_invitation(a.create_invitation(), a.identity_id)
    a.complete_pairing(resp, b2.identity_id, old)
    assert cat(a.complete_pairing, resp3, b3.identity_id, old) == Category.APPROVAL_MISMATCH
    assert list(states(a).values()).count("ACTIVE") == 1


class Crash(Exception):
    pass


@pytest.mark.parametrize("point", ["complete_pairing", "before_commit"])
def test_failed_initiator_completion_does_not_revoke(mk, point):
    a, b, b2 = mk(), mk(), mk()
    old = pair(a, b)
    resp = b2.accept_invitation(a.create_invitation(), a.identity_id)
    a._store.fault_hook = lambda p: (_ for _ in ()).throw(Crash()) if p == point else None
    with pytest.raises(Crash):
        a.complete_pairing(resp, b2.identity_id, old)
    a._store.fault_hook = None
    assert states(a) == {old: "ACTIVE"}
    send(b, a, old)


@pytest.mark.parametrize("point", ["accept_invitation", "before_commit"])
def test_failed_responder_completion_does_not_revoke(mk, point):
    a, b, a2 = mk(), mk(), mk()
    old = pair(a, b)
    inv = a2.create_invitation()
    b._store.fault_hook = lambda p: (_ for _ in ()).throw(Crash()) if p == point else None
    with pytest.raises(Crash):
        b.accept_invitation(inv, a2.identity_id, old)
    b._store.fault_hook = None
    assert states(b) == {old: "ACTIVE"}
    send(a, b, old)


def test_rejected_completion_does_not_revoke(mk, clock):
    a, b = mk(), mk()
    old = pair(a, b)
    # expired invitation
    b2 = mk()
    resp = b2.accept_invitation(a.create_invitation(lifetime_ms=60_000), a.identity_id)
    clock.advance(60_001)
    assert cat(a.complete_pairing, resp, b2.identity_id, old) == Category.PAIRING_EXPIRED
    assert states(a) == {old: "ACTIVE"}
    # replacement identity reusing the old peer's signing key, or its (still ACTIVE) encryption key
    for pid, text in (crafted_response(a, crypto.KemPrivateKey.generate().public, b._sig),
                      crafted_response(a, b._ident.x25519_public, crypto.SigningKey.generate())):
        assert cat(a.complete_pairing, text, pid, old) == Category.PAIRING_CONFLICT
        assert states(a) == {old: "ACTIVE"}


def test_replaced_peer_keys_after_replacement(mk):
    a, b, b2 = mk(), mk(), mk()
    old = pair(a, b)
    a.complete_pairing(b2.accept_invitation(a.create_invitation(), a.identity_id), b2.identity_id, old)
    # the replaced peer's unproven encryption key no longer blocks (no permanent poisoning) ...
    pid, text = crafted_response(a, b._ident.x25519_public, crypto.SigningKey.generate())
    a.complete_pairing(text, pid)
    # ... but its proven signing key stays reserved
    pid, text = crafted_response(a, crypto.KemPrivateKey.generate().public, b._sig)
    assert cat(a.complete_pairing, text, pid) == Category.PAIRING_CONFLICT


def test_same_identity_repairing_unaffected_by_cross_type_checks(mk):
    a = mk()
    while True:
        b = mk()
        if crypto.x25519_public_ok(b._ident.ed25519_public):
            break
    first = pair(a, b)
    resp = b.accept_invitation(a.create_invitation(), a.identity_id, first)
    second = a.complete_pairing(resp, b.identity_id, first).relationship_id
    a.revoke_relationship(second)
    b.revoke_relationship(second)
    third = pair(a, b)
    assert states(a) == {first: "REVOKED", second: "REVOKED", third: "ACTIVE"}
