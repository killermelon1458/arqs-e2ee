"""Rev 3 pre-deferral validation (PROTOCOL_V1 draft Rev 3 section 8.2.1, SPEC-03/K-09).

An unknown-relationship message may be PAIRING_DEFERRED only after every check that does not
need the trusted sender key passed; any failure is PERMANENT_REJECT; after pairing, deferred
items are fully revalidated (section 8.1 from step 1)."""
import pytest

from arqs_e2ee import Category, Limits, Outcome, crypto, wire
from arqs_e2ee.cbor import EMPTY_MAP, Tag, encode
from conftest import CTX

L, P = crypto.L, crypto.P


def setup(mk, limits=None):
    """b: receiver with its own PENDING invitation; c: responder that already holds the
    relationship (b does not know it until completion)."""
    b = mk(limits=limits)
    c = mk()
    inv = b.create_invitation()
    resp = c.accept_invitation(inv, b.identity_id)
    rel = c.list_peers()[0].relationship_id
    return b, c, resp, rel


def craft(snd, rcp, rel, *, sig=None, payload=b"probe", mid=b"\x05" * 16, context=CTX):
    inner = wire.message_payload(context, rel, snd.identity_id, rcp.identity_id, mid, payload)
    s = snd._sig.sign(wire.sig_structure(inner)) if sig is None else sig(snd._sig.sign(wire.sig_structure(inner)))
    signed = encode(Tag(18, [wire.PROTECTED, EMPTY_MAP, inner, s]))
    enc_ct = crypto.hpke_seal(rcp._ident.x25519_public, wire.hpke_info(rcp.identity_id), signed)
    return wire.encode_envelope(rcp.identity_id, enc_ct)


def s_plus(k):
    return lambda s: s[:32] + (int.from_bytes(s[32:], "little") + k).to_bytes(32, "little")


def first_not_decodable():
    return next(k for k in range(2, 10_000) if not crypto.ed25519_decodes(k.to_bytes(32, "little")))


def first_noncanonical_large_order():
    k = next(k for k in range(2, 19) if crypto.ed25519_decodes(k.to_bytes(32, "little"))
             and k.to_bytes(32, "little") not in crypto.ED25519_SMALL_ORDER)
    return (P + k).to_bytes(32, "little")


BAD_SIGS = {
    "S+L": s_plus(L),
    "S=L": lambda s: s[:32] + L.to_bytes(32, "little"),
    "S=2^256-1": lambda s: s[:32] + b"\xff" * 32,
    **{f"R-small-order-{i}": (lambda so: lambda s: so + s[32:])(so)
       for i, so in enumerate(sorted(crypto.ED25519_SMALL_ORDER))},
    **{f"R-x0-sign-{i}": (lambda so: lambda s: so + s[32:])(so) for i, so in enumerate(sorted(crypto.ED25519_X0_SIGN1))},
    "R-noncanonical-y": lambda s: first_noncanonical_large_order() + s[32:],
    "all-zero": lambda s: b"\x00" * 64,
}


def test_valid_unknown_relationship_is_deferred(mk):
    b, c, _resp, rel = setup(mk)
    r = b.open(c.seal(rel, b"x").envelope)
    assert (r.outcome, r.category, r.verified) == (Outcome.PAIRING_DEFERRED, Category.UNKNOWN_PEER, None)


@pytest.mark.parametrize("name", sorted(BAD_SIGS))
def test_key_independent_signature_checks_reject(mk, name):
    b, c, _resp, rel = setup(mk)
    r = b.open(craft(c, b, rel, sig=BAD_SIGS[name]))
    assert (r.outcome, r.category) == (Outcome.PERMANENT_REJECT, Category.INVALID_SIGNATURE)
    assert b.deferred_entries() == []


def test_well_encoded_but_invalid_signature_is_deferred_then_rejected(mk):
    """Signature validity needs the pinned key: deferral is allowed, the full rerun rejects."""
    b, c, resp, rel = setup(mk)
    flip = lambda s: s[:32] + bytes([s[32] ^ 1]) + s[33:]  # noqa: E731 - S stays < L
    env = craft(c, b, rel, sig=flip)
    r = b.open(env)
    assert r.outcome is Outcome.PAIRING_DEFERRED
    assert b.defer(env, r).newly_stored
    b.complete_pairing(resp, c.identity_id)
    items = b.reprocess_deferred()
    assert [(i.result.outcome, i.result.category) for i in items] == [(Outcome.PERMANENT_REJECT,
                                                                        Category.INVALID_SIGNATURE)]


def test_canonical_R_not_on_curve_is_deferred_then_rejected(mk):
    """SPEC-18 (Rev 4 section 8.2.1 item 7): R decodability is not a pre-deferral check."""
    b, c, resp, rel = setup(mk)
    k = first_not_decodable()
    env = craft(c, b, rel, sig=lambda s: k.to_bytes(32, "little") + s[32:])
    r = b.open(env)
    assert r.outcome is Outcome.PAIRING_DEFERRED
    b.defer(env, r)
    b.complete_pairing(resp, c.identity_id)
    [item] = b.reprocess_deferred()
    assert (item.result.outcome, item.result.category) == (Outcome.PERMANENT_REJECT, Category.INVALID_SIGNATURE)


def test_payload_limit_applies_before_deferral(mk):
    b, c, _resp, rel = setup(mk, Limits(max_payload=64))
    assert b.open(craft(c, b, rel, payload=b"a" * 64)).outcome is Outcome.PAIRING_DEFERRED
    r = b.open(craft(c, b, rel, payload=b"a" * 65))
    assert (r.outcome, r.category) == (Outcome.PERMANENT_REJECT, Category.PAYLOAD_TOO_LARGE)


def test_context_and_recipient_checked_before_deferral(mk):
    b, c, _resp, rel = setup(mk)
    r = b.open(craft(c, b, rel, context="org.example.other"))
    assert (r.outcome, r.category) == (Outcome.PERMANENT_REJECT, Category.CONTEXT_MISMATCH)
    other = mk()
    inner = wire.message_payload(CTX, rel, c.identity_id, other.identity_id, b"\x01" * 16, b"x")
    signed = wire.sign1(inner, c._sig)
    env = wire.encode_envelope(b.identity_id, crypto.hpke_seal(b._ident.x25519_public, wire.hpke_info(b.identity_id),
                                                               signed))
    r = b.open(env)
    assert (r.outcome, r.category) == (Outcome.PERMANENT_REJECT, Category.WRONG_RECIPIENT)


def test_tombstone_matches_relationship_id_not_sender(mk):
    a, b = mk(), mk()
    inv = a.create_invitation()
    resp = b.accept_invitation(inv, a.identity_id)
    rel = a.complete_pairing(resp, b.identity_id).relationship_id
    b.revoke_relationship(rel)
    b.create_invitation()  # B now has a pending invitation
    m = mk()  # unrelated signer reusing the revoked relationship ID
    r = b.open(craft(m, b, rel))
    assert (r.outcome, r.category) == (Outcome.PERMANENT_REJECT, Category.PEER_REVOKED)
    # the revoked peer itself under a fresh, unknown relationship ID: sender ID is not a reason to reject
    r = b.open(craft(a, b, b"\x77" * 32))
    assert r.outcome is Outcome.PAIRING_DEFERRED


def test_no_eligible_invitation_rejects(mk):
    b, c, _resp, rel = setup(mk)
    b.cancel_invitation(b.list_invitations()[0].invitation_id)
    r = b.open(c.seal(rel, b"x").envelope)
    assert (r.outcome, r.category) == (Outcome.PERMANENT_REJECT, Category.UNKNOWN_PEER)


def test_expired_invitation_rejects(mk, clock):
    b, c, _resp, rel = setup(mk, Limits(invitation_lifetime_ms=1000))
    clock.advance(1000)
    r = b.open(c.seal(rel, b"x").envelope)
    assert (r.outcome, r.category) == (Outcome.PERMANENT_REJECT, Category.UNKNOWN_PEER)


def test_deferral_capacity_checked_at_open(mk):
    b, c, _resp, rel = setup(mk, Limits(deferral_max_entries=1))
    e1, e2 = c.seal(rel, b"1").envelope, c.seal(rel, b"2").envelope
    assert b.defer(e1, b.open(e1)).newly_stored
    assert b.open(e1).outcome is Outcome.PAIRING_DEFERRED  # exact ciphertext already in custody
    r = b.open(e2)
    assert (r.outcome, r.category) == (Outcome.PERMANENT_REJECT, Category.LIMIT_EXCEEDED)
    assert b.defer(e2, r).outcome is Outcome.PERMANENT_REJECT  # pass-through, nothing stored
    assert len(b.deferred_entries()) == 1


def test_deferred_items_fully_revalidated_after_pairing(mk):
    b, c, resp, rel = setup(mk)
    env = c.seal(rel, b"early").envelope
    b.defer(env, b.open(env))
    b.complete_pairing(resp, c.identity_id)
    [item] = b.reprocess_deferred()
    assert item.result.verified is not None and item.result.verified.payload == b"early"
    assert b.accept_verified(item.result.verified).outcome is Outcome.ACCEPTED
