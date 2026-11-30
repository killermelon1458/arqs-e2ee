"""Adversarial review tests (AI-assisted review, not a professional audit).

Each test asserts the behaviour the specification requires; a FAILING test demonstrates a
finding. Tests that pass document a checked-and-sound area or the current behaviour of a
hardening gap (named ``test_observe_*``).
"""
import sqlite3
import threading
import time

import pytest

from arqs_e2ee import (E2EE, Category, InsecurePlaintextKeys, Outcome, SqliteStore, SystemClock, crypto, wire)
from arqs_e2ee.api import OpenResult
from conftest import CTX, open_sqlite, pair


# --------------------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------------------

class PreemptedClock(SystemClock):
    """Real wall clock. In the thread named in ``slow_threads`` the caller is descheduled
    for ``delay`` seconds right after sampling (models preemption / GC pause / busy wait
    between ``_now_checked`` and ``BEGIN IMMEDIATE``)."""

    def __init__(self, slow_threads, delay):
        super().__init__()
        self.slow = slow_threads
        self.delay = delay

    def now_ms(self):
        v = super().now_ms()
        if threading.current_thread().name in self.slow:
            time.sleep(self.delay)
        return v


def _clock_row(path, lid):
    c = sqlite3.connect(path)
    try:
        return c.execute("SELECT high_water_ms, unreliable FROM clock_state WHERE lid=?", (lid,)).fetchone()
    finally:
        c.close()


def _unknown_rel_envelopes(receiver, n):
    """Envelopes that pass every section 8.2.1 check at ``receiver`` (unknown relationship):
    an attacker only needs the receiver's public invitation."""
    out = []
    for i in range(n):
        snd = crypto.SigningKey.generate()
        sender_id = wire.Identity(crypto.KemPrivateKey.generate().public, snd.public).identity_id
        inner = wire.message_payload(CTX, crypto.random_bytes(32), sender_id, receiver.identity_id,
                                     crypto.random_bytes(16), b"x")
        signed = wire.sign1(inner, snd)
        enc_ct = crypto.hpke_seal(receiver.public_identity().x25519_public,
                                  wire.hpke_info(receiver.identity_id), signed)
        out.append(wire.encode_envelope(receiver.identity_id, enc_ct))
    return out


# --------------------------------------------------------------------------------------
# F1: wall clock sampled outside the serialising transaction -> false rollback detection
# --------------------------------------------------------------------------------------

def test_F1_concurrent_invitation_ops_do_not_cause_false_clock_rollback(sqlite_path):
    """Section 6.1: rollback is 'current wall time below the mark'. Two legitimate concurrent
    operations on a correct clock must not be classified as a rollback."""
    st = open_sqlite(sqlite_path, create=True)
    clk = PreemptedClock({"slow"}, 0.3)
    E2EE.initialize(st, CTX, clock=clk)
    a = E2EE.load(open_sqlite(sqlite_path), clock=clk)  # thread "slow"
    b = E2EE.load(open_sqlite(sqlite_path), clock=clk)  # thread "fast"
    errs = {}

    def run(name, eng):
        try:
            eng.create_invitation()
        except Exception as e:  # noqa: BLE001
            errs[name] = e

    t1 = threading.Thread(target=run, args=("slow", a), name="slow")
    t1.start()
    time.sleep(0.05)  # "slow" sampled its time first, then was descheduled
    t2 = threading.Thread(target=run, args=("fast", b), name="fast")
    t2.start()
    t1.join()
    t2.join()
    states = [(i.state, i.reason) for i in b.list_invitations()]
    # Expected: both invitations PENDING, no clock failure.
    assert "slow" not in errs, f"slow thread failed: {errs.get('slow')!r}; invitations={states}"
    assert all(s == "PENDING" for s, _ in states), states


def test_F1_attacker_envelopes_processed_concurrently_cancel_pending_invitation(sqlite_path):
    """Remote trigger: while the user has a PENDING invitation, anyone holding the public
    invitation can send unknown-relationship envelopes. A receiver processing inbound packets
    on several worker threads (README: an E2EE instance may be shared across threads) runs
    ``_deferral_admission`` -> ``_clock_gate`` with a wall time sampled before BEGIN IMMEDIATE.
    Real SystemClock, no injected delay."""
    st = open_sqlite(sqlite_path, create=True)
    recv = E2EE.initialize(st, CTX, clock=SystemClock())
    recv.create_invitation()
    envs = _unknown_rel_envelopes(recv, 64)
    workers = 8
    stop = time.monotonic() + 8.0
    barrier = threading.Barrier(workers)

    def worker(k):
        eng = E2EE.load(open_sqlite(sqlite_path), clock=SystemClock())
        barrier.wait()
        i = k
        while time.monotonic() < stop:
            eng.open(envs[i % len(envs)])
            i += workers
            if _clock_row(sqlite_path, recv.identity_id)[1]:
                return

    ts = [threading.Thread(target=worker, args=(k,)) for k in range(workers)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    hw, unreliable = _clock_row(sqlite_path, recv.identity_id)
    invs = [(i.state, i.reason) for i in recv.list_invitations()]
    assert not unreliable, f"false clock rollback: invitations now {invs}"
    with_error = None
    try:
        recv.create_invitation()
    except Exception as e:  # noqa: BLE001
        with_error = e
    assert with_error is None, repr(with_error)


# --------------------------------------------------------------------------------------
# F2: defer() trusts a caller-supplied OpenResult and does not bind it to the envelope
# --------------------------------------------------------------------------------------

def test_F2_defer_rejects_envelope_that_never_passed_predeferral(mk):
    """Section 8.2.1 / ARQS mapping: admit to quarantine only after every pre-deferral check.
    ``defer`` docs say it 'rechecks all of this atomically'."""
    a, b = mk(), mk()
    a.create_invitation()
    pending = frozenset(i.invitation_id for i in a.list_invitations())
    garbage = b"\x82" + b"\x00" * 100  # not an envelope at all
    forged = OpenResult(None, Outcome.PAIRING_DEFERRED, Category.UNKNOWN_PEER, pending)
    r = a.defer(garbage, forged)
    assert r.outcome is Outcome.PERMANENT_REJECT, (r, a.deferred_entries())


def test_F2_defer_binds_result_to_envelope(mk):
    """A PAIRING_DEFERRED result for envelope X must not admit a different envelope Y
    (e.g. one for a tombstoned relationship, which section 8.2.1 item 8 rejects)."""
    a, c, x = mk(), mk(), mk()
    rel = pair(a, c)
    y = c.seal(rel, b"to-revoked").envelope
    a.revoke_relationship(rel)
    assert a.open(y).outcome is Outcome.PERMANENT_REJECT  # tombstone
    inv_text = a.create_invitation()
    x.accept_invitation(inv_text, a.identity_id)  # x now holds a relationship unknown to a
    xrel = x.list_peers()[0].relationship_id
    good = x.seal(xrel, b"early").envelope
    res_good = a.open(good)
    assert res_good.outcome is Outcome.PAIRING_DEFERRED
    r = a.defer(y, res_good)  # mismatched envelope
    assert r.outcome is Outcome.PERMANENT_REJECT, (r, a.deferred_entries())


# --------------------------------------------------------------------------------------
# F3: non-bytes envelope types are classified PERMANENT_REJECT (data loss on ACK)
# --------------------------------------------------------------------------------------

def test_F3_bytearray_envelope_is_not_permanently_rejected(paired):
    a, b, rel = paired
    env = a.seal(rel, b"hello").envelope
    r = b.open(bytearray(env))
    # A caller type error is not a property of the input; classifying it PERMANENT_REJECT
    # makes a carrier ACK `received` and drop a valid message.
    assert r.outcome is not Outcome.PERMANENT_REJECT, r


# --------------------------------------------------------------------------------------
# F4: write_inbox that ends the transaction is not detected
# --------------------------------------------------------------------------------------

def test_F4_write_inbox_that_commits_is_detected(sqlite_path, clock):
    st = open_sqlite(sqlite_path, create=True)
    a = E2EE.initialize(InMemoryStoreFactory(), CTX, clock=clock)
    b = E2EE.initialize(st, CTX, clock=clock)
    rel = pair(a, b)
    v = b.open(a.seal(rel, b"m").envelope).verified

    def writer(conn, ver):
        conn.execute("CREATE TABLE IF NOT EXISTS inbox (p BLOB)")
        conn.execute("INSERT INTO inbox VALUES (?)", (ver.payload,))
        conn.execute("COMMIT")  # application bug / executescript() side effect
        raise RuntimeError("application failure after its write")

    with pytest.raises(Exception):
        b.accept_verified(v, writer)
    c = sqlite3.connect(sqlite_path)
    inbox = c.execute("SELECT COUNT(*) FROM inbox").fetchone()[0]
    c.close()
    # Section 9: 'A failed application write rolls back the replay insertion' - and the
    # inbox write must not survive a failed acceptance either.
    assert inbox == 0, "inbox row committed although acceptance failed"


def InMemoryStoreFactory():  # noqa: N802
    from arqs_e2ee import InMemoryTestStore
    return InMemoryTestStore()


# --------------------------------------------------------------------------------------
# F5: store file permissions
# --------------------------------------------------------------------------------------

def test_F5_store_file_not_world_readable(tmp_path, clock):
    import os
    import stat
    p = str(tmp_path / "s.sqlite3")
    old = os.umask(0o022)
    try:
        st = SqliteStore(p, key_protector=InsecurePlaintextKeys(), create=True)
        E2EE.initialize(st, CTX, clock=clock)
    finally:
        os.umask(old)
    for f in (p, p + "-wal"):
        if os.path.exists(f):
            mode = stat.S_IMODE(os.stat(f).st_mode)
            assert mode & 0o077 == 0, f"{os.path.basename(f)} mode {oct(mode)}"


# --------------------------------------------------------------------------------------
# F6: retired private keys remain recoverable from the database file after reset
# --------------------------------------------------------------------------------------

def test_F6_reset_identity_does_not_leave_old_private_key_bytes_in_files(sqlite_path, clock):
    """Section 5.1 reset 'retires the old private keys'. With WAL, the deleted identity row
    (old private key, plaintext or AES-wrapped under the unchanged wrapping key) stays in the
    -wal file until it is overwritten; free-page scrubbing depends on the SQLite build's
    SECURE_DELETE default, which the store does not set."""
    import glob
    st = open_sqlite(sqlite_path, create=True)
    e = E2EE.initialize(st, CTX, clock=clock)
    old_seed = e._sig.seed_bytes()  # noqa: SLF001 - test inspection only
    e.reset_identity()
    leaks = [f for f in glob.glob(sqlite_path + "*") if old_seed in open(f, "rb").read()]
    assert not leaks, f"retired Ed25519 seed present in {leaks}"


# --------------------------------------------------------------------------------------
# F4b: executescript() inside write_inbox silently ends the acceptance transaction:
# two concurrent acceptances of the SAME message both write the inbox
# --------------------------------------------------------------------------------------

def test_F4b_executescript_in_write_inbox_breaks_at_most_once(sqlite_path, clock):
    from arqs_e2ee import InMemoryTestStore
    a = E2EE.initialize(InMemoryTestStore(), CTX, clock=clock)
    b = E2EE.initialize(open_sqlite(sqlite_path, create=True), CTX, clock=clock)
    rel = pair(a, b)
    env = a.seal(rel, b"pay").envelope
    b1 = E2EE.load(open_sqlite(sqlite_path), clock=clock)
    b2 = E2EE.load(open_sqlite(sqlite_path), clock=clock)
    v1, v2 = b1.open(env).verified, b2.open(env).verified
    gate, go = threading.Event(), threading.Event()
    results = {}

    def writer(conn, ver, pause):
        conn.executescript("CREATE TABLE IF NOT EXISTS inbox (p BLOB);")  # idiomatic schema guard
        if pause:
            gate.set()
            go.wait(5)
        conn.execute("INSERT INTO inbox VALUES (?)", (ver.payload,))

    def t1():
        results[1] = b1.accept_verified(v1, lambda c, v: writer(c, v, True)).outcome

    th = threading.Thread(target=t1)
    th.start()
    gate.wait(5)
    results[2] = b2.accept_verified(v2, lambda c, v: writer(c, v, False)).outcome
    go.set()
    th.join()
    c = sqlite3.connect(sqlite_path)
    n = c.execute("SELECT COUNT(*) FROM inbox").fetchone()[0]
    c.close()
    assert n == 1, f"inbox rows={n}, outcomes={results}"
