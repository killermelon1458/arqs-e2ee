"""Section 9 replay/acceptance and section 8.2 pairing deferral."""
import multiprocessing as mp
import sqlite3
import threading

import pytest

from arqs_e2ee import Category, E2EE, Limits, OpenResult, Outcome, crypto, wire
from arqs_e2ee.text import decode_artifact
from conftest import CTX, T0, open_sqlite, pair
import _workers


def acc(eng, env, writer=None):
    r = eng.open(env)
    if r.verified is None:
        return r.outcome, r.category
    a = eng.accept_verified(r.verified, writer)
    return a.outcome, a.category


def sealed_with_mid(snd, rcp, rel, mid, payload):
    inner = wire.message_payload(CTX, rel, snd.identity_id, rcp.identity_id, mid, payload)
    signed = wire.sign1(inner, snd._sig)
    return wire.encode_envelope(rcp.identity_id, crypto.hpke_seal(rcp._ident.x25519_public,
                                                                  wire.hpke_info(rcp.identity_id), signed))


def test_replay_matrix(paired, mk):
    a, b, rel = paired
    s = a.seal(rel, b"op-1")
    assert acc(b, s.envelope) == (Outcome.ACCEPTED, None)
    assert acc(b, s.envelope) == (Outcome.DUPLICATE, None)  # same envelope
    assert acc(b, a.reencrypt(rel, s.signed_message).envelope) == (Outcome.DUPLICATE, None)  # new ciphertext
    conflict = sealed_with_mid(a, b, rel, s.message_id, b"op-1-modified")
    assert acc(b, conflict) == (Outcome.PERMANENT_REJECT, Category.MESSAGE_ID_CONFLICT)
    assert b._store._connection().execute("SELECT count FROM replay_conflict").fetchone() == (1,)
    # same message id in a different relationship is independent
    c = mk()
    rel_cb = pair(c, b)
    assert acc(b, sealed_with_mid(c, b, rel_cb, s.message_id, b"op-1")) == (Outcome.ACCEPTED, None)
    # a business replay with a fresh message id is a new message (application idempotency is separate)
    assert acc(b, a.seal(rel, b"op-1").envelope) == (Outcome.ACCEPTED, None)


def test_delayed_unseen_message_accepted(paired):
    a, b, rel = paired
    old = a.seal(rel, b"old")
    for i in range(5):
        assert acc(b, a.seal(rel, b"new%d" % i).envelope)[0] is Outcome.ACCEPTED
    assert acc(b, old.envelope)[0] is Outcome.ACCEPTED


def test_inbox_write_failure_rolls_back_replay(paired):
    a, b, rel = paired
    conn = b._store._connection()
    conn.execute(_workers.INBOX)
    s = a.seal(rel, b"x")

    def failing(c, v):
        _workers.inbox_writer(c, v)
        raise RuntimeError("application write failed")

    v = b.open(s.envelope).verified
    with pytest.raises(RuntimeError):
        b.accept_verified(v, failing)
    assert conn.execute("SELECT COUNT(*) FROM replay").fetchone() == (0,)
    assert conn.execute("SELECT COUNT(*) FROM app_inbox").fetchone() == (0,)
    assert b.accept_verified(v, _workers.inbox_writer).outcome is Outcome.ACCEPTED
    assert conn.execute("SELECT COUNT(*) FROM app_inbox").fetchone() == (1,)


def test_application_owned_transaction(tmp_path, clock, mk):
    path = str(tmp_path / "b.db")
    b = E2EE.initialize(open_sqlite(path, create=True), CTX, clock=clock)
    a = mk()
    rel = pair(a, b)
    s = a.seal(rel, b"app-tx")
    v = b.open(s.envelope).verified
    app = b._store.connect_application()
    app.execute(_workers.INBOX)
    app.execute("BEGIN IMMEDIATE")
    assert b.accept_in_transaction(app, v).outcome is Outcome.ACCEPTED
    _workers.inbox_writer(app, v)
    app.execute("ROLLBACK")  # application decides to roll back -> still eligible
    app.execute("BEGIN IMMEDIATE")
    assert b.accept_in_transaction(app, v).outcome is Outcome.ACCEPTED
    _workers.inbox_writer(app, v)
    app.execute("COMMIT")
    app.execute("BEGIN IMMEDIATE")
    assert b.accept_in_transaction(app, v).outcome is Outcome.DUPLICATE
    app.execute("ROLLBACK")
    with pytest.raises(Exception):
        b.accept_in_transaction(app, v)  # not inside a transaction


def test_concurrent_acceptance_threads(tmp_path, clock, mk):
    path = str(tmp_path / "b.db")
    b = E2EE.initialize(open_sqlite(path, create=True), CTX, clock=clock)
    a = mk()
    rel = pair(a, b)
    s = a.seal(rel, b"once")
    out = []
    barrier = threading.Barrier(16)

    def worker():
        eng = E2EE.load(open_sqlite(path), clock=clock)
        v = eng.open(s.envelope).verified
        barrier.wait()
        out.append(eng.accept_verified(v, _workers.inbox_writer).outcome)

    ts = [threading.Thread(target=worker) for _ in range(16)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sorted(o.value for o in out) == ["ACCEPTED"] + ["DUPLICATE"] * 15
    c = sqlite3.connect(path)
    assert c.execute("SELECT COUNT(*) FROM app_inbox").fetchone() == (1,)
    assert c.execute("SELECT COUNT(*) FROM replay").fetchone() == (1,)


def test_concurrent_acceptance_processes(tmp_path, clock, mk):
    path = str(tmp_path / "b.db")
    b = E2EE.initialize(open_sqlite(path, create=True), CTX, clock=clock)
    a = mk()
    rel = pair(a, b)
    s = a.seal(rel, b"once-mp")
    ctx = mp.get_context("spawn")
    with ctx.Manager() as m:
        evt = m.Event()
        with ctx.Pool(8) as pool:
            res = [pool.apply_async(_workers.accept_worker, (path, T0, s.envelope, evt)) for _ in range(8)]
            import time
            time.sleep(1.0)
            evt.set()
            outs = sorted(r.get(timeout=60) for r in res)
    assert outs == ["ACCEPTED"] + ["DUPLICATE"] * 7
    c = sqlite3.connect(path)
    assert c.execute("SELECT COUNT(*) FROM app_inbox").fetchone() == (1,)


# --- deferral ------------------------------------------------------------------------------

def deferral_setup(mk, limits=None):
    b = mk(limits=limits)  # receiver with a pending invitation
    c = mk()
    inv = b.create_invitation()
    resp = c.accept_invitation(inv, b.identity_id)
    rel = c.list_peers()[0].relationship_id
    return b, c, resp, rel


def test_pairing_deferral_then_completion(mk):
    b, c, resp, rel = deferral_setup(mk)
    env = c.seal(rel, b"early message").envelope
    r = b.open(env)
    assert r.outcome is Outcome.PAIRING_DEFERRED and r.verified is None  # unknown sender stays unverified
    assert "early" not in repr(r)
    d = b.defer(env, r)
    assert d.outcome is Outcome.PAIRING_DEFERRED and d.newly_stored
    assert not b.defer(env, b.open(env)).newly_stored  # deduplicated
    b.complete_pairing(resp, c.identity_id)
    items = b.reprocess_deferred()
    assert len(items) == 1 and items[0].result.verified.payload == b"early message"
    assert b.accept_verified(items[0].result.verified).outcome is Outcome.ACCEPTED
    assert b.release_deferred(items[0].digest)
    assert b.deferred_entries() == []


def test_no_pending_invitation_means_reject(mk):
    b, c, resp, rel = deferral_setup(mk)
    env = c.seal(rel, b"m").envelope
    inv_id = b.list_invitations()[0].invitation_id
    b.cancel_invitation(inv_id)
    r = b.open(env)
    assert (r.outcome, r.category) == (Outcome.PERMANENT_REJECT, Category.UNKNOWN_PEER)


def test_deferral_residence_expiry_and_terminal_marker(mk, clock):
    b, c, resp, rel = deferral_setup(mk, Limits(deferral_residence_ms=1000))
    env = c.seal(rel, b"m").envelope
    assert b.defer(env, b.open(env)).newly_stored
    first = b.deferred_entries()[0][2]
    clock.advance(500)
    b.defer(env, b.open(env))
    assert b.deferred_entries()[0][2] == first  # first receipt tracked, not latest retry
    clock.advance(500)
    d = b.defer(env, b.open(env))
    assert d.outcome is Outcome.PERMANENT_REJECT  # expired; redelivery does not restart deferral
    assert b.deferred_entries()[0][1] == 1  # terminal marker retained while invitation pending
    b.complete_pairing(resp, c.identity_id)
    assert b.reprocess_deferred() == []  # expired entries are not reprocessed
    assert b.deferred_entries() == []  # marker dropped once its invitation ended


def test_deferral_quotas_include_markers(mk, clock):
    b, c, resp, rel = deferral_setup(mk, Limits(deferral_max_entries=2, deferral_residence_ms=1000))
    envs = [c.seal(rel, b"m%d" % i).envelope for i in range(3)]
    assert b.defer(envs[0], b.open(envs[0])).newly_stored
    clock.advance(1000)  # envs[0] becomes a terminal marker on next evaluation
    assert b.defer(envs[1], b.open(envs[1])).newly_stored
    d = b.defer(envs[2], b.open(envs[2]))
    assert (d.outcome, d.category) == (Outcome.PERMANENT_REJECT, Category.LIMIT_EXCEEDED)
    b2, c2, _r2, rel2 = deferral_setup(mk, Limits(deferral_max_bytes=600))
    e1 = c2.seal(rel2, b"x" * 200).envelope
    e2 = c2.seal(rel2, b"y" * 200).envelope
    assert b2.defer(e1, b2.open(e1)).newly_stored
    assert b2.defer(e2, b2.open(e2)).outcome is Outcome.PERMANENT_REJECT


def test_deferral_bound_to_invitation_set_at_first_receipt(mk):
    b, c, resp, rel = deferral_setup(mk)
    env = c.seal(rel, b"m").envelope
    b.defer(env, b.open(env))
    inv1 = b.list_invitations()[0].invitation_id
    b.create_invitation()  # later invitation does not extend eligibility
    b.cancel_invitation(inv1)
    assert b.reprocess_deferred() == []
    assert b.deferred_entries() == []


def test_revoked_deferred_ciphertext(mk):
    b, c, resp, rel = deferral_setup(mk)
    env = c.seal(rel, b"m").envelope
    b.defer(env, b.open(env))
    b.complete_pairing(resp, c.identity_id)
    b.revoke_relationship(rel)
    items = b.reprocess_deferred()
    assert items[0].result.category == Category.PEER_REVOKED


def test_deferral_clock_rollback_expires(mk, clock):
    b, c, resp, rel = deferral_setup(mk)
    env = c.seal(rel, b"m").envelope
    clock.advance(10_000)
    b.defer(env, b.open(env))
    clock.set(T0)
    r = b.open(env)
    assert r.outcome is Outcome.PERMANENT_REJECT  # pending invitations invalidated by rollback
    assert b.reprocess_deferred() == []


# --- Rev 4 section 8.2 (PY-F08, user-approved 2026-11-30) ---------------------------------------

def _unrelated_sender(mk, b, inv):
    """An attacker who saw b's public invitation answers it but b never completes with it."""
    e = mk()
    e.accept_invitation(inv, b.identity_id)
    return e.seal(e.list_peers()[0].relationship_id, b"spoof").envelope


def test_still_unverifiable_after_reprocess_rejected_despite_unrelated_invitation(mk):
    b, c = mk(), mk()
    inv = b.create_invitation()
    resp = c.accept_invitation(inv, b.identity_id)
    spoof = _unrelated_sender(mk, b, inv)
    assert b.defer(spoof, b.open(spoof)).newly_stored
    unrelated = b.create_invitation()  # created after first receipt: not associated
    b.complete_pairing(resp, c.identity_id)
    assert len(b.deferred_entries()) == 1  # CONSUMED invitation: kept until reprocessed (case 1)
    items = b.reprocess_deferred()
    assert [(i.result.outcome, i.result.category) for i in items] == [(Outcome.PERMANENT_REJECT, Category.UNKNOWN_PEER)]
    assert b.deferred_entries() == []
    # Its own invitation set ended, so a re-send is a new bounded opportunity under the later invitation.
    assert b.defer(spoof, b.open(spoof)).newly_stored
    del unrelated


def test_new_receipt_after_rejection_is_new_period_bounded_by_quota(mk, clock):
    """Approved Rev 4 (section 8.2 rule 6): previously rejected ciphertext received anew during a later
    PENDING invitation starts a new deferral period; retries never extend it; quotas still apply."""
    b, c = mk(limits=Limits(deferral_max_entries=1)), mk()
    inv = b.create_invitation()
    resp = c.accept_invitation(inv, b.identity_id)
    spoof = _unrelated_sender(mk, b, inv)
    assert b.defer(spoof, b.open(spoof)).newly_stored
    conn = b._store._connection()
    first_deadline = conn.execute("SELECT deadline_ms FROM deferred").fetchone()[0]
    b.create_invitation()
    b.complete_pairing(resp, c.identity_id)
    assert [i.result.outcome for i in b.reprocess_deferred()] == [Outcome.PERMANENT_REJECT]
    assert conn.execute("SELECT COUNT(*) FROM deferred").fetchone()[0] == 0
    clock.advance(5000)
    assert b.defer(spoof, b.open(spoof)).newly_stored
    deadline = conn.execute("SELECT deadline_ms FROM deferred").fetchone()[0]
    assert deadline == clock.now_ms() + b.limits.deferral_residence_ms and deadline > first_deadline
    clock.advance(5000)
    assert not b.defer(spoof, b.open(spoof)).newly_stored
    assert conn.execute("SELECT deadline_ms FROM deferred").fetchone()[0] == deadline
    other = _unrelated_sender(mk, b, b.create_invitation())
    r = b.open(other)
    assert r.outcome is Outcome.PERMANENT_REJECT  # deferral capacity is a section 8.2.1 check
    assert not b.defer(other, r).newly_stored


def test_entry_kept_while_own_invitation_pending_with_original_deadline(mk, clock):
    b, c = mk(), mk()
    inv = b.create_invitation()
    other = b.create_invitation()  # pending at first receipt: associated
    resp = c.accept_invitation(inv, b.identity_id)
    spoof = _unrelated_sender(mk, b, other)
    assert b.defer(spoof, b.open(spoof)).newly_stored
    (digest, _t, first), = b.deferred_entries()
    deadline = b._store._connection().execute("SELECT deadline_ms FROM deferred").fetchone()[0]
    clock.advance(1000)
    assert not b.defer(spoof, b.open(spoof)).newly_stored  # retry: deduplicated
    b.complete_pairing(resp, c.identity_id)
    items = b.reprocess_deferred()
    assert [i.result.outcome for i in items] == [Outcome.PAIRING_DEFERRED]
    assert b.deferred_entries() == [(digest, 0, first)]  # first receipt unchanged
    assert b._store._connection().execute("SELECT deadline_ms FROM deferred").fetchone()[0] == deadline
    b.cancel_invitation(wire.parse_pairing_artifact(decode_artifact(other)).invitation_id)
    # No associated invitation is PENDING; the CONSUMED one keeps the entry only until a complete
    # revalidation, which now rejects it promptly.
    assert [i.result.outcome for i in b.reprocess_deferred()] == [Outcome.PERMANENT_REJECT]
    assert b.deferred_entries() == []


def test_transient_reprocess_preserves_ciphertext_until_deadline(mk, clock, monkeypatch):
    b, c, resp, rel = deferral_setup(mk, Limits(deferral_residence_ms=5000))
    env = c.seal(rel, b"early").envelope
    assert b.defer(env, b.open(env)).newly_stored
    b.complete_pairing(resp, c.identity_id)
    real_open = b.open
    monkeypatch.setattr(b, "open", lambda e: OpenResult(None, Outcome.TRANSIENT, None))
    assert [i.result.outcome for i in b.reprocess_deferred()] == [Outcome.TRANSIENT]
    assert len(b.deferred_entries()) == 1  # custody copy kept
    monkeypatch.setattr(b, "open", real_open)
    items = b.reprocess_deferred()
    assert items[0].result.verified.payload == b"early"
    clock.advance(5000)
    assert b.reprocess_deferred() == []  # an unreleased entry still ends at its original deadline


def test_clock_rollback_keeps_entries_awaiting_reprocess(mk, clock):
    """Rev 4 section 8.2 rule 2: clock uncertainty does not discard ciphertext tied to a CONSUMED
    invitation before its complete reprocess (Rev 3 Python marked it terminal)."""
    b, c, resp, rel = deferral_setup(mk)
    env = c.seal(rel, b"early").envelope
    clock.advance(10_000)
    assert b.defer(env, b.open(env)).newly_stored
    b.complete_pairing(resp, c.identity_id)
    clock.set(T0)  # rollback below the high-water mark
    b.report_clock_unreliable()
    items = b.reprocess_deferred()
    assert items[0].result.verified.payload == b"early"
