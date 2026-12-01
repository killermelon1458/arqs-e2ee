"""Section 6 pairing state machines."""
import sqlite3

import pytest

from arqs_e2ee import E2EE, Category, E2EEError, InMemoryTestStore, Limits, ManualClock, wire
from arqs_e2ee.text import decode_artifact, encode_artifact
from conftest import CTX, T0, open_sqlite, pair

DAY = 86_400_000


def cat(fn, *a, **k):
    with pytest.raises(E2EEError) as ei:
        fn(*a, **k)
    return ei.value.category


def inv_states(e):
    return {i.invitation_id: i.state for i in e.list_invitations()}


def dump(e):
    conn = e._store._connection()
    return [tuple(r) for t in ("identity", "invitation", "responder", "relationship", "replay", "clock_state", "deferred")
            for r in conn.execute(f"SELECT * FROM {t}")]


def test_offline_exchange_and_identical_relationship_ids(mk):
    a, b = mk(), mk()
    inv = a.create_invitation()
    resp = b.accept_invitation(inv, a.identity_id)
    r = a.complete_pairing(resp, b.identity_id)
    pa, pb = a.list_peers(), b.list_peers()
    assert pa[0].relationship_id == pb[0].relationship_id == r.relationship_id
    assert (pa[0].role, pb[0].role) == ("initiator", "responder")
    assert pa[0].peer_identity_id == b.identity_id and pb[0].peer_identity_id == a.identity_id
    assert r.relationship_id == wire.relationship_id(decode_artifact(inv), decode_artifact(resp))


def test_inspect_is_read_only(mk):
    a, b = mk(), mk()
    inv = a.create_invitation()
    before_a, before_b = dump(a), dump(b)
    res = b.inspect_artifact(inv)
    assert res.kind == "invitation" and res.identity_id == a.identity_id
    resp = b.accept_invitation(inv, a.identity_id)
    before_a = dump(a)
    assert a.inspect_artifact(resp).kind == "response"
    assert dump(a) == before_a
    assert before_b != dump(b)  # accept did mutate b (sanity)


def test_explicit_approval_required(mk):
    a, b = mk(), mk()
    inv = a.create_invitation()
    assert cat(b.accept_invitation, inv, b"\x00" * 32) == Category.APPROVAL_MISMATCH
    assert b.list_peers() == []
    resp = b.accept_invitation(inv, a.identity_id)
    assert cat(a.complete_pairing, resp, a.identity_id) == Category.APPROVAL_MISMATCH
    assert list(inv_states(a).values()) == ["PENDING"]


def test_context_mismatch(mk):
    a, b = mk(), mk(context="org.example.other")
    inv = a.create_invitation()
    assert cat(b.inspect_artifact, inv) == Category.CONTEXT_MISMATCH
    assert cat(b.accept_invitation, inv, a.identity_id) == Category.CONTEXT_MISMATCH


def test_expired_invitation_wall_clock(mk, clock):
    a, b = mk(), mk()
    inv = a.create_invitation(lifetime_ms=1000)
    resp = b.accept_invitation(inv, a.identity_id)
    clock.advance(1000)
    assert cat(a.complete_pairing, resp, b.identity_id) == Category.PAIRING_EXPIRED
    assert list(inv_states(a).values()) == ["EXPIRED"]  # persisted at first observation
    clock.set(T0)  # going back: rollback detected but EXPIRED never reopens
    assert cat(a.complete_pairing, resp, b.identity_id) == Category.PAIRING_EXPIRED


def test_expired_by_monotonic_evidence_same_boot(mk, clock):
    a, b = mk(), mk()
    inv = a.create_invitation(lifetime_ms=1000)
    resp = b.accept_invitation(inv, a.identity_id)
    clock.advance_monotonic(1000)  # wall clock frozen, monotonic elapsed
    assert cat(a.complete_pairing, resp, b.identity_id) == Category.PAIRING_EXPIRED


def test_monotonic_not_compared_across_boot_domains(mk, clock):
    a, b = mk(), mk()
    inv = a.create_invitation(lifetime_ms=10_000)
    resp = b.accept_invitation(inv, a.identity_id)
    clock.reboot("boot-2")
    clock.advance_monotonic(10**9)  # huge value in a different domain is ignored
    assert a.complete_pairing(resp, b.identity_id).peer_identity_id == b.identity_id


def test_cancelled_invitation(mk):
    a, b = mk(), mk()
    inv = a.create_invitation()
    iid = decode_artifact(inv)
    inv_id = wire.parse_pairing_artifact(iid).invitation_id
    assert a.cancel_invitation(inv_id) == "CANCELLED"
    resp = b.accept_invitation(inv, a.identity_id)
    assert cat(a.complete_pairing, resp, b.identity_id) == Category.PAIRING_CANCELLED
    assert cat(a.cancel_invitation, inv_id) == Category.PAIRING_CANCELLED  # non-PENDING (INTEROP_CLI rev 2)
    assert cat(a.cancel_invitation, b"\x01" * 32) == Category.UNKNOWN_INVITATION


def test_consumed_exact_retry_idempotent_and_different_response_rejected(mk):
    a, b, c = mk(), mk(), mk()
    inv = a.create_invitation()
    resp_b = b.accept_invitation(inv, a.identity_id)
    resp_c = c.accept_invitation(inv, a.identity_id)  # attacker/other responder
    r1 = a.complete_pairing(resp_b, b.identity_id)
    assert a.complete_pairing(resp_b, b.identity_id) == r1  # exact retry
    assert cat(a.complete_pairing, resp_c, c.identity_id) == Category.PAIRING_ALREADY_USED
    inv_id = wire.parse_pairing_artifact(decode_artifact(inv)).invitation_id
    assert cat(a.cancel_invitation, inv_id) == Category.PAIRING_ALREADY_USED
    assert len(a.list_peers()) == 1


def test_declined_response_leaves_pending_and_other_response_accepted(mk):
    a, b, c = mk(), mk(), mk()
    inv = a.create_invitation()
    resp_b = b.accept_invitation(inv, a.identity_id)
    resp_c = c.accept_invitation(inv, a.identity_id)
    a.inspect_artifact(resp_b)  # inspect then decline (do nothing)
    assert list(inv_states(a).values()) == ["PENDING"]
    r = a.complete_pairing(resp_c, c.identity_id)
    assert r.peer_identity_id == c.identity_id
    assert cat(a.complete_pairing, resp_b, b.identity_id) == Category.PAIRING_ALREADY_USED


def test_wrong_transcript_hash(mk):
    a, b = mk(), mk()
    inv = a.create_invitation()
    pi = wire.parse_pairing_artifact(decode_artifact(inv))
    bad = wire.sign1(wire.response_payload(pi.invitation_id, b"\x00" * 32, CTX, b._ident), b._sig)
    assert cat(a.complete_pairing, encode_artifact(bad), b.identity_id) == Category.PAIRING_CONFLICT
    assert list(inv_states(a).values()) == ["PENDING"]


def test_self_pairing_rejected(mk):
    a = mk()
    inv = a.create_invitation()
    assert cat(a.accept_invitation, inv, a.identity_id) == Category.PAIRING_CONFLICT
    pi = wire.parse_pairing_artifact(decode_artifact(inv))
    own = wire.sign1(wire.response_payload(pi.invitation_id, pi.invitation_hash, CTX, a._ident), a._sig)
    assert cat(a.complete_pairing, encode_artifact(own), a.identity_id) == Category.PAIRING_CONFLICT


def test_peer_reusing_local_key_rejected(mk, clock):
    from arqs_e2ee import crypto
    from arqs_e2ee.testing import engine_from_keys
    a = mk()
    # attacker identity that reuses a's X25519 public key with its own signing key
    sig = crypto.SigningKey.generate()
    ident = wire.Identity(a._ident.x25519_public, sig.public)
    inv = wire.sign1(wire.invitation_payload(b"\x07" * 32, CTX, ident), sig)
    assert cat(a.accept_invitation, encode_artifact(inv), ident.identity_id) == Category.PAIRING_CONFLICT


def test_key_reuse_across_distinct_peers_rejected(mk):
    from arqs_e2ee import crypto
    a, b = mk(), mk()
    pair(a, b)
    sig = crypto.SigningKey.generate()
    ident = wire.Identity(b._ident.x25519_public, sig.public)  # reuses b's X25519 key
    inv = wire.sign1(wire.invitation_payload(b"\x08" * 32, CTX, ident), sig)
    assert cat(a.accept_invitation, encode_artifact(inv), ident.identity_id) == Category.PAIRING_CONFLICT


def _squatter_completes(a, x_public, sig):
    """Pair `a` (initiator) with a responder identity carrying an arbitrary encryption key."""
    ident = wire.Identity(x_public, sig.public)
    pi = wire.parse_pairing_artifact(decode_artifact(a.create_invitation()))
    resp = wire.sign1(wire.response_payload(pi.invitation_id, pi.invitation_hash, CTX, ident), sig)
    return ident, encode_artifact(resp)


def test_kr_r8_encryption_key_squatter_blocks_only_while_active(mk):
    """KR-R8 (Rev 4 section 6.4): encryption-key reuse is rejected against ACTIVE peers only."""
    from arqs_e2ee import crypto
    a, b = mk(), mk()
    eve_ident, eve_resp = _squatter_completes(a, b._ident.x25519_public, crypto.SigningKey.generate())
    eve_rel = a.complete_pairing(eve_resp, eve_ident.identity_id).relationship_id
    inv = a.create_invitation()
    resp_b = b.accept_invitation(inv, a.identity_id)
    assert cat(a.complete_pairing, resp_b, b.identity_id) == Category.PAIRING_CONFLICT  # Eve ACTIVE
    a.revoke_relationship(eve_rel)
    assert a.complete_pairing(resp_b, b.identity_id).peer_identity_id == b.identity_id  # now allowed
    # and the reverse direction: a fresh squatter of b's (now ACTIVE) key is rejected again
    mallory_ident, mallory_resp = _squatter_completes(a, b._ident.x25519_public, crypto.SigningKey.generate())
    assert cat(a.complete_pairing, mallory_resp, mallory_ident.identity_id) == Category.PAIRING_CONFLICT


def _peer_with_x25519_valid_signing_key(mk):
    """Cross-type reuse needs signing-key bytes that also pass strict X25519 validation (~50%)."""
    from arqs_e2ee import crypto
    while True:
        b = mk()
        if crypto.x25519_public_ok(b._ident.ed25519_public):
            return b


def test_kr_r8_cross_type_squat_of_signing_key_blocks_only_while_active(mk):
    """A revoked peer whose unproven encryption key equals b's signing key does not block b."""
    from arqs_e2ee import crypto
    a, b = mk(), _peer_with_x25519_valid_signing_key(mk)
    eve_ident, eve_resp = _squatter_completes(a, b._ident.ed25519_public, crypto.SigningKey.generate())
    eve_rel = a.complete_pairing(eve_resp, eve_ident.identity_id).relationship_id
    inv = a.create_invitation()
    resp_b = b.accept_invitation(inv, a.identity_id)
    assert cat(a.complete_pairing, resp_b, b.identity_id) == Category.PAIRING_CONFLICT
    a.revoke_relationship(eve_rel)
    assert a.complete_pairing(resp_b, b.identity_id).peer_identity_id == b.identity_id


def test_kr_r8_historical_signing_key_reuse_still_rejected(mk):
    """A revoked peer's proven signing key stays reserved for that identity (both roles)."""
    from arqs_e2ee import crypto
    a, b = mk(), _peer_with_x25519_valid_signing_key(mk)
    rel = pair(a, b)
    a.revoke_relationship(rel)
    new_ident, new_resp = _squatter_completes(a, crypto.KemPrivateKey.generate().public, b._sig)
    assert cat(a.complete_pairing, new_resp, new_ident.identity_id) == Category.PAIRING_CONFLICT
    # signing key of the revoked peer presented as a new peer's encryption key: also rejected
    other_ident, other_resp = _squatter_completes(a, b._ident.ed25519_public, crypto.SigningKey.generate())
    assert cat(a.complete_pairing, other_resp, other_ident.identity_id) == Category.PAIRING_CONFLICT


def test_responder_collision_index(mk):
    a, b = mk(), mk()
    inv1 = a.create_invitation()
    b.accept_invitation(inv1, a.identity_id)
    pi = wire.parse_pairing_artifact(decode_artifact(inv1))
    from arqs_e2ee import crypto
    # A different initiator reusing the same invitation id is a different collision-index entry.
    sig2, x2 = crypto.SigningKey.generate(), crypto.KemPrivateKey.generate()
    ident2 = wire.Identity(x2.public, sig2.public)
    other = wire.sign1(wire.invitation_payload(pi.invitation_id, CTX, ident2), sig2)
    b.accept_invitation(encode_artifact(other), ident2.identity_id)
    # A genuine collision (same initiator/context/id, different bytes) needs a second valid signature
    # over the same payload (e.g. a randomized-nonce signer). Model the previously answered artifact
    # with different bytes by rewriting the stored invitation hash.
    conn = b._store._connection()
    conn.execute("UPDATE responder SET invitation_hash=? WHERE invitation_hash=?", (b"\xaa" * 32, pi.invitation_hash))
    assert cat(b.accept_invitation, inv1, a.identity_id) == Category.PAIRING_CONFLICT


def test_simultaneous_pairing_requires_explicit_choice(mk):
    a, b = mk(), mk()
    inv_a, inv_b = a.create_invitation(), b.create_invitation()
    resp_from_b = b.accept_invitation(inv_a, a.identity_id)  # b: rel1 ACTIVE (responder)
    resp_from_a = a.accept_invitation(inv_b, b.identity_id)  # a: rel2 ACTIVE (responder)
    rel1 = b.list_peers()[0].relationship_id
    rel2 = a.list_peers()[0].relationship_id
    assert rel1 != rel2
    # neither side silently replaces: the second commit conflicts on both sides
    assert cat(a.complete_pairing, resp_from_b, b.identity_id) == Category.PAIRING_CONFLICT
    assert cat(b.complete_pairing, resp_from_a, a.identity_id) == Category.PAIRING_CONFLICT
    # users select transcript rel1: a explicitly replaces rel2, b cancels its own invitation
    assert a.complete_pairing(resp_from_b, b.identity_id, rel2).relationship_id == rel1
    b.cancel_invitation(wire.parse_pairing_artifact(decode_artifact(inv_b)).invitation_id)
    assert {p.relationship_id: p.state for p in a.list_peers()} == {rel1: "ACTIVE", rel2: "REVOKED"}
    assert {p.relationship_id: p.state for p in b.list_peers()} == {rel1: "ACTIVE"}


def test_explicit_replacement(mk):
    a, b = mk(), mk()
    old = pair(a, b)
    inv = a.create_invitation()
    assert cat(b.accept_invitation, inv, a.identity_id) == Category.PAIRING_CONFLICT
    assert cat(b.accept_invitation, inv, a.identity_id, b"\x09" * 32) == Category.APPROVAL_MISMATCH
    resp = b.accept_invitation(inv, a.identity_id, old)
    states_b = {p.relationship_id: p.state for p in b.list_peers()}
    assert states_b[old] == "REVOKED" and list(states_b.values()).count("ACTIVE") == 1
    assert cat(a.complete_pairing, resp, b.identity_id) == Category.PAIRING_CONFLICT  # needs a's approval too
    r = a.complete_pairing(resp, b.identity_id, old)
    assert r.replaced_relationship_id == old and r.relationship_id != old
    # stale approval (old already revoked) is rejected
    inv2 = a.create_invitation()
    assert cat(b.accept_invitation, inv2, a.identity_id, old) == Category.APPROVAL_MISMATCH


def test_replacement_of_peer_with_new_identity(mk):
    a, b = mk(), mk()
    old = pair(a, b)
    b2 = mk()  # peer reinstalled: new keys
    inv = a.create_invitation()
    resp = b2.accept_invitation(inv, a.identity_id)
    r = a.complete_pairing(resp, b2.identity_id, old)
    st = {p.relationship_id: p.state for p in a.list_peers()}
    assert st == {old: "REVOKED", r.relationship_id: "ACTIVE"}


def test_abandoned_responder_revocation_and_no_reactivation(mk):
    a, b = mk(), mk()
    inv = a.create_invitation()
    resp = b.accept_invitation(inv, a.identity_id)
    rel = b.list_peers()[0].relationship_id
    assert b.revoke_relationship(rel) == "REVOKED"
    assert cat(b.accept_invitation, inv, a.identity_id) == Category.PAIRING_ALREADY_USED
    conn = b._store._connection()
    assert conn.execute("SELECT state FROM responder").fetchall() == [("REVOKED",)]
    # A can still complete (it cannot know); A's relationship exists but B's is revoked
    a.complete_pairing(resp, b.identity_id)
    assert b.revoke_relationship(rel) == "REVOKED"  # idempotent no-op


def test_initiator_retry_after_revoke_no_reactivation(mk):
    a, b = mk(), mk()
    inv = a.create_invitation()
    resp = b.accept_invitation(inv, a.identity_id)
    r = a.complete_pairing(resp, b.identity_id)
    a.revoke_relationship(r.relationship_id)
    assert cat(a.complete_pairing, resp, b.identity_id) == Category.PAIRING_ALREADY_USED
    conn = a._store._connection()
    assert conn.execute("SELECT state FROM invitation").fetchall() == [("CONSUMED",)]


def test_clock_rollback_before_observed_expiry_and_recovery(mk, clock):
    a, b = mk(), mk()
    inv1 = a.create_invitation(lifetime_ms=DAY)
    clock.advance(5000)
    inv2 = a.create_invitation(lifetime_ms=3000)  # expires at T0+8000
    clock.advance(10_000)  # high water T0+15000 recorded on next op
    a.list_invitations()
    resp1 = b.accept_invitation(inv1, a.identity_id)
    clock.set(T0 + 1000)  # rollback below high-water mark
    assert cat(a.complete_pairing, resp1, b.identity_id) == Category.CLOCK_UNRELIABLE
    st = {i.invitation_id: (i.state, i.reason) for i in a.list_invitations()}
    assert sorted(st.values()) == [("CANCELLED", "clock-rollback"), ("EXPIRED", "expired")]
    assert cat(a.create_invitation) == Category.CLOCK_UNRELIABLE
    clock.set(T0 + 20_000)  # even a "corrected" clock needs explicit acknowledgment
    assert cat(a.create_invitation) == Category.CLOCK_UNRELIABLE
    a.acknowledge_clock_correction()
    inv3 = a.create_invitation()
    resp3 = b.accept_invitation(inv3, a.identity_id, b.list_peers()[0].relationship_id)
    assert a.complete_pairing(resp3, b.identity_id).peer_identity_id == b.identity_id
    assert cat(a.complete_pairing, resp1, b.identity_id) == Category.PAIRING_CANCELLED  # no reopening
    del inv2


def inspect_id(text):
    return wire.parse_pairing_artifact(decode_artifact(text)).invitation_id


def test_rollback_records_expired_only_with_monotonic_evidence(mk, clock):
    """PY-F06b (Rev 4 section 6.1): the high-water mark may itself be a bogus future time, so
    a rollback marks a pending invitation EXPIRED only when monotonic time proves expiry."""
    a, b = mk(), mk()
    short = a.create_invitation(lifetime_ms=5000)  # wall expiry T0+5000; monotonic created at 0
    clock.advance(1000)
    proven = a.create_invitation(lifetime_ms=2000)  # wall expiry T0+3000; monotonic created at 1000 ms
    long_inv = a.create_invitation(lifetime_ms=DAY)
    resp = b.accept_invitation(long_inv, a.identity_id)
    clock.advance(9000, monotonic=False)  # wall clock jumps ahead; monotonic time does not
    clock.advance_monotonic(2100)  # real elapsed time: 3100 ms for "short", 2100 ms for "proven"
    a.complete_pairing(resp, b.identity_id)  # advances the mark to T0+10000; sweeps nothing else
    clock.set(T0 + 2000)  # rollback; the mark says both expired, the wall clock says neither
    assert cat(a.create_invitation) == Category.CLOCK_UNRELIABLE
    st = {i.invitation_id: (i.state, i.reason) for i in a.list_invitations()}
    assert st[inspect_id(short)] == ("CANCELLED", "clock-rollback")  # Rev 3 Python recorded EXPIRED
    assert st[inspect_id(proven)] == ("EXPIRED", "expired")
    assert st[inspect_id(long_inv)][0] == "CONSUMED"


def test_report_clock_unreliable_uses_monotonic_evidence(mk, clock):
    a = mk()
    a.create_invitation(lifetime_ms=100)
    keep = a.create_invitation(lifetime_ms=DAY)
    clock.advance_monotonic(200)
    a.report_clock_unreliable()
    st = {i.invitation_id: (i.state, i.reason) for i in a.list_invitations()}
    assert st.pop(inspect_id(keep)) == ("CANCELLED", "clock-unreliable")
    assert list(st.values()) == [("EXPIRED", "expired")]


def test_high_water_survives_restart(sqlite_path, clock):
    a = E2EE.initialize(open_sqlite(sqlite_path, create=True), CTX, clock=clock)
    clock.advance(100_000)
    a.create_invitation()
    clock.set(T0)
    a2 = E2EE.load(open_sqlite(sqlite_path), clock=clock)
    assert cat(a2.create_invitation) == Category.CLOCK_UNRELIABLE
    assert [i.state for i in a2.list_invitations()] == ["CANCELLED"]


def test_report_clock_unreliable(mk):
    a = mk()
    a.create_invitation()
    a.report_clock_unreliable()
    assert [i.reason for i in a.list_invitations()] == ["clock-unreliable"]
    assert cat(a.create_invitation) == Category.CLOCK_UNRELIABLE


def test_lifetime_bounds_and_pending_quota(mk, clock):
    a = mk(limits=Limits(max_pending_invitations=2))
    for bad in (0, -1, 2**63, 1.5, True):
        assert cat(a.create_invitation, bad) == Category.INVALID_ARGUMENT
    clock.set(2**63 - 10)
    assert cat(a.create_invitation, 100) == Category.INVALID_ARGUMENT  # overflow-checked
    clock.set(T0 + 1)
    a.create_invitation()
    a.create_invitation()
    assert cat(a.create_invitation) == Category.LIMIT_EXCEEDED


def test_exact_response_retry_after_restart(tmp_path, clock):
    pa, pb = str(tmp_path / "a.db"), str(tmp_path / "b.db")
    a = E2EE.initialize(open_sqlite(pa, create=True), CTX, clock=clock)
    b = E2EE.initialize(open_sqlite(pb, create=True), CTX, clock=clock)
    inv = a.create_invitation()
    resp = b.accept_invitation(inv, a.identity_id)
    b2 = E2EE.load(open_sqlite(pb), clock=clock)  # restart
    assert b2.accept_invitation(inv, a.identity_id) == resp
    a2 = E2EE.load(open_sqlite(pa), clock=clock)
    r = a2.complete_pairing(resp, b.identity_id)
    a3 = E2EE.load(open_sqlite(pa), clock=clock)
    assert a3.complete_pairing(resp, b.identity_id) == r


@pytest.mark.parametrize("point", ["accept_invitation", "complete_pairing", "create_invitation", "before_commit"])
def test_crash_before_commit_leaves_no_partial_state(sqlite_path, clock, point):
    class Crash(Exception):
        pass

    sa = open_sqlite(sqlite_path, create=True)
    a = E2EE.initialize(sa, CTX, clock=clock)
    b = E2EE.initialize(InMemoryTestStore(), CTX, clock=clock)
    inv = a.create_invitation() if point != "create_invitation" else None

    def hook(p):
        if p == point:
            raise Crash()

    if point == "create_invitation":
        sa.fault_hook = hook
        with pytest.raises(Crash):
            a.create_invitation()
        sa.fault_hook = None
        assert a.list_invitations() == []
        return
    if point == "accept_invitation":
        b._store.fault_hook = hook
        with pytest.raises(Crash):
            b.accept_invitation(inv, a.identity_id)
        b._store.fault_hook = None
        assert b.list_peers() == []
        resp = b.accept_invitation(inv, a.identity_id)
        assert a.complete_pairing(resp, b.identity_id)
        return
    resp = b.accept_invitation(inv, a.identity_id)
    sa.fault_hook = hook
    with pytest.raises(Crash):
        a.complete_pairing(resp, b.identity_id)
    sa.fault_hook = None
    a2 = E2EE.load(open_sqlite(sqlite_path), clock=clock)
    assert a2.list_peers() == [] and [i.state for i in a2.list_invitations()] == ["PENDING"]
    assert a2.complete_pairing(resp, b.identity_id)


def test_concurrent_completion_single_winner(sqlite_path, clock):
    import threading
    a = E2EE.initialize(open_sqlite(sqlite_path, create=True), CTX, clock=clock)
    b = E2EE.initialize(InMemoryTestStore(), CTX, clock=clock)
    c = E2EE.initialize(InMemoryTestStore(), CTX, clock=clock)
    inv = a.create_invitation()
    rb, rc = b.accept_invitation(inv, a.identity_id), c.accept_invitation(inv, a.identity_id)
    results = []

    def run(resp, who):
        eng = E2EE.load(open_sqlite(sqlite_path), clock=clock)
        try:
            results.append(("ok", eng.complete_pairing(resp, who.identity_id).peer_identity_id))
        except E2EEError as e:
            results.append(("err", e.category))

    ts = [threading.Thread(target=run, args=(r, w)) for r, w in [(rb, b), (rc, c)] * 4]
    [t.start() for t in ts]
    [t.join() for t in ts]
    winners = {r[1] for r in results if r[0] == "ok"}
    assert len(winners) == 1
    assert all(r[1] == Category.PAIRING_ALREADY_USED for r in results if r[0] == "err")
    assert len([p for p in a.list_peers() if p.state == "ACTIVE"]) == 1


def test_relationship_quota(mk):
    a = mk(limits=Limits(max_relationships=1))
    pair(a, mk())
    inv = a.create_invitation()
    resp = mk().accept_invitation(inv, a.identity_id)
    peer = wire.parse_pairing_artifact(decode_artifact(resp)).identity.identity_id
    assert cat(a.complete_pairing, resp, peer) == Category.LIMIT_EXCEEDED


def test_unique_active_index_enforced_by_schema(paired):
    a, b, rel = paired
    conn = a._store._connection()
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("INSERT INTO relationship SELECT lid, ?, peer_identity_id, peer_x25519, peer_ed25519, context, "
                     "profile, role, 'ACTIVE', created_ms, NULL FROM relationship", (b"\x00" * 32,))
