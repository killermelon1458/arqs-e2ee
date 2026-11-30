"""Regression tests for the adversarial review findings PYR-F1..F8 (AI-assisted review,
review/python 883f9b1; fixes recorded as PY-F31..PY-F41 in docs/findings/python.md) and the
lead addendum items R5, R6, R7.

The original review tests are kept (F4/F4b adjusted only where they encoded the old
"exception propagates" behaviour; see their docstrings). Each asserts the behaviour the
specification requires.
"""
import multiprocessing as mp
import os
import sqlite3
import threading
import time

import pytest

import _review_mp
from arqs_e2ee import (E2EE, AesGcmKeyProtector, Category, E2EEError, InMemoryTestStore, InsecurePlaintextKeys,
                       ManualClock, Outcome, SqliteStore, SystemClock, crypto, wire)
from arqs_e2ee.api import OpenResult, VerifiedMessage
from conftest import CTX, T0, open_sqlite, pair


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


_unknown_rel_envelopes = _review_mp.unknown_rel_envelopes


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
    """Adjusted: the fix refuses transaction control inside write_inbox and reports the
    violation as TRANSIENT (instead of propagating the callback's exception). The property
    is unchanged: nothing the callback wrote survives a failed acceptance."""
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

    r = b.accept_verified(v, writer)
    assert (r.outcome, r.category) == (Outcome.TRANSIENT, Category.STORAGE_FAILURE)
    c = sqlite3.connect(sqlite_path)
    tables = {n for (n,) in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    inbox = c.execute("SELECT COUNT(*) FROM inbox").fetchone()[0] if "inbox" in tables else 0
    replay = c.execute("SELECT COUNT(*) FROM replay").fetchone()[0]
    c.close()
    assert replay == 0
    # Section 9: 'A failed application write rolls back the replay insertion' - and the
    # inbox write must not survive a failed acceptance either.
    assert inbox == 0, "inbox row committed although acceptance failed"
    # the message is still acceptable afterwards with a well-behaved writer
    def good(conn, ver):
        conn.execute("CREATE TABLE IF NOT EXISTS inbox2 (p BLOB)")
        conn.execute("INSERT INTO inbox2 VALUES (?)", (ver.payload,))

    ok = b.accept_verified(v, good)
    assert ok.outcome is Outcome.ACCEPTED
    assert b.accept_verified(v).outcome is Outcome.DUPLICATE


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
    """Adjusted: executescript() (implicit COMMIT) inside write_inbox is refused and reported
    TRANSIENT, so the inbox table is pre-created and the concurrent pair is followed by a
    well-behaved retry. Property unchanged: at most one inbox row for one message."""
    a = E2EE.initialize(InMemoryTestStore(), CTX, clock=clock)
    b = E2EE.initialize(open_sqlite(sqlite_path, create=True), CTX, clock=clock)
    rel = pair(a, b)
    c = sqlite3.connect(sqlite_path)
    c.execute("CREATE TABLE inbox (p BLOB)")
    c.commit()
    c.close()
    env = a.seal(rel, b"pay").envelope
    b1 = E2EE.load(open_sqlite(sqlite_path), clock=clock)
    b2 = E2EE.load(open_sqlite(sqlite_path), clock=clock)
    v1, v2 = b1.open(env).verified, b2.open(env).verified
    gate = threading.Event()
    results = {}

    def writer(conn, ver, pause):
        try:
            conn.executescript("CREATE TABLE IF NOT EXISTS inbox (p BLOB);")  # idiomatic schema guard
        finally:
            if pause:
                gate.set()
                time.sleep(0.3)  # hold the write lock while the other acceptance starts
        conn.execute("INSERT INTO inbox VALUES (?)", (ver.payload,))

    def t1():
        results[1] = b1.accept_verified(v1, lambda c, v: writer(c, v, True)).outcome

    th = threading.Thread(target=t1)
    th.start()
    assert gate.wait(5)
    results[2] = b2.accept_verified(v2, lambda c, v: writer(c, v, False)).outcome
    th.join()
    assert results == {1: Outcome.TRANSIENT, 2: Outcome.TRANSIENT}, results

    def good(conn, ver):
        conn.execute("INSERT INTO inbox VALUES (?)", (ver.payload,))

    outs = sorted(o.value for o in (b1.accept_verified(v1, good).outcome, b2.accept_verified(v2, good).outcome))
    assert outs == ["ACCEPTED", "DUPLICATE"]
    c = sqlite3.connect(sqlite_path)
    n = c.execute("SELECT COUNT(*) FROM inbox").fetchone()[0]
    c.close()
    assert n == 1, f"inbox rows={n}, outcomes={results}"


def test_F4c_write_inbox_contract_variants(sqlite_path, clock):
    """conn.commit(), ROLLBACK, RELEASE of the library savepoint: all refused -> TRANSIENT,
    nothing committed. Own nested savepoints remain allowed."""
    a = E2EE.initialize(InMemoryTestStore(), CTX, clock=clock)
    b = E2EE.initialize(open_sqlite(sqlite_path, create=True), CTX, clock=clock)
    rel = pair(a, b)
    v = b.open(a.seal(rel, b"m").envelope).verified

    def mk(stmt):
        def w(conn, ver):
            conn.execute("CREATE TABLE IF NOT EXISTS ib (p BLOB)")
            conn.execute("INSERT INTO ib VALUES (?)", (ver.payload,))
            if stmt == "commit()":
                conn.commit()
            else:
                try:
                    conn.execute(stmt)
                except sqlite3.DatabaseError:
                    pass  # swallowing the refusal does not hide the violation
        return w

    for stmt in ("COMMIT", "END", "ROLLBACK", "BEGIN", "RELEASE arqs_e2ee_inbox",
                 "ROLLBACK TO arqs_e2ee_inbox", "commit()"):
        r = b.accept_verified(v, mk(stmt))
        assert r.outcome is Outcome.TRANSIENT, (stmt, r)
        c = sqlite3.connect(sqlite_path)
        assert c.execute("SELECT COUNT(*) FROM replay").fetchone()[0] == 0, stmt
        assert c.execute("SELECT COUNT(*) FROM sqlite_master WHERE name='ib'").fetchone()[0] == 0, stmt
        c.close()

    def nested(conn, ver):
        conn.execute("CREATE TABLE IF NOT EXISTS ib (p BLOB)")
        conn.execute("SAVEPOINT app_sp")
        conn.execute("INSERT INTO ib VALUES (x'00')")
        conn.execute("ROLLBACK TO app_sp")
        conn.execute("RELEASE app_sp")
        conn.execute("INSERT INTO ib VALUES (?)", (ver.payload,))

    assert b.accept_verified(v, nested).outcome is Outcome.ACCEPTED
    c = sqlite3.connect(sqlite_path)
    assert c.execute("SELECT COUNT(*) FROM ib").fetchone()[0] == 1
    c.close()

    def boom(conn, ver):
        raise ValueError("app failure")
    v2 = b.open(a.seal(rel, b"m2").envelope).verified
    with pytest.raises(ValueError):  # an ordinary callback exception still propagates
        b.accept_verified(v2, boom)


# ======================================================================================
# Additional regression tests added with the fixes
# ======================================================================================

def test_F1_processes_real_clock_mixed_invitations_and_receive(sqlite_path):
    """Real concurrency across processes with the real SystemClock: receive-path admissions
    and invitation creations interleave; no false rollback, every invitation stays usable."""
    st = open_sqlite(sqlite_path, create=True)
    recv = E2EE.initialize(st, CTX, clock=SystemClock())
    recv.create_invitation()
    envs = _unknown_rel_envelopes(recv, 24)
    stop = time.time() + 4.0
    ctx = mp.get_context("spawn")
    with ctx.Pool(4) as pool:
        seen = pool.starmap(_review_mp.open_worker,
                            [(sqlite_path, envs, k, 4, stop, k % 2 == 0) for k in range(4)])
    flat = set().union(*map(set, seen))
    hw, unreliable = _clock_row(sqlite_path, recv.identity_id)
    assert not unreliable, flat
    assert not any(s.startswith("invite:CLOCK") for s in flat), flat
    assert "invite-ok" in flat
    states = {i.state for i in recv.list_invitations()}
    assert states <= {"PENDING", "EXPIRED"} and "PENDING" in states, states
    for i in recv.list_invitations():  # make room under the pending-invitation limit
        if i.state == "PENDING":
            recv.cancel_invitation(i.invitation_id)
    recv.create_invitation()  # still allowed: no clock failure


def test_F1_threads_real_clock_pairing_and_invitations(sqlite_path):
    """Threads, real clock: create/complete/list/open run concurrently with a preempting clock
    (delay after sampling, now inside the write lock). No operation sees CLOCK_UNRELIABLE."""
    from arqs_e2ee import Limits
    clk = PreemptedClock({"slow-0", "slow-2"}, 0.05)
    lim = Limits(max_pending_invitations=64)
    recv = E2EE.initialize(open_sqlite(sqlite_path, create=True), CTX, clock=clk, limits=lim)
    peers = [E2EE.initialize(InMemoryTestStore(), CTX, clock=SystemClock()) for _ in range(4)]
    responses = []
    for p in peers:
        inv = recv.create_invitation()
        responses.append((p.accept_invitation(inv, recv.identity_id), p.identity_id))
    envs = _unknown_rel_envelopes(recv, 8)
    errs = []

    def run(k):
        eng = E2EE.load(open_sqlite(sqlite_path), clock=clk, limits=lim)
        try:
            for j in range(4):
                if k < 4 and j == 0:
                    eng.complete_pairing(*responses[k])
                eng.create_invitation()
                eng.open(envs[(k + j) % len(envs)])
                eng.list_invitations()
        except Exception as e:  # noqa: BLE001
            errs.append(e)

    ts = [threading.Thread(target=run, args=(k,), name=f"slow-{k}" if k % 2 == 0 else f"fast-{k}")
          for k in range(6)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert not errs, errs
    assert not _clock_row(sqlite_path, recv.identity_id)[1]
    assert len([p for p in recv.list_peers() if p.state == "ACTIVE"]) == 4


def test_F1_time_sampled_inside_write_lock(sqlite_path, clock):
    """Every clock-consuming write path samples the clock only while the write lock is held."""
    st = open_sqlite(sqlite_path, create=True)
    observed = []

    class SpyClock(ManualClock):
        def now_ms(self):
            c = sqlite3.connect(sqlite_path, timeout=0)
            try:
                c.execute("BEGIN IMMEDIATE")
                c.execute("ROLLBACK")
                observed.append("unlocked")
            except sqlite3.OperationalError:
                observed.append("locked")
            finally:
                c.close()
            return super().now_ms()

    spy = SpyClock(T0, monotonic_domain="boot-1")
    a = E2EE.initialize(st, CTX, clock=spy)
    b = E2EE.initialize(InMemoryTestStore(), CTX, clock=clock)
    inv = a.create_invitation()
    resp = b.accept_invitation(inv, a.identity_id)
    a.list_invitations()
    a.create_invitation()
    env = _unknown_rel_envelopes(a, 1)[0]
    a.defer(env, a.open(env))
    a.reprocess_deferred()
    a.complete_pairing(resp, b.identity_id)
    a.cancel_invitation(next(i.invitation_id for i in a.list_invitations() if i.state == "PENDING"))
    a.acknowledge_clock_correction()
    a.reset_identity()
    assert observed and set(observed) == {"locked"}, observed


def test_F1_expiry_overflow_checked_inside_transaction(sqlite_path):
    from arqs_e2ee.limits import I63_MAX
    clk = ManualClock(I63_MAX - 10)
    e = E2EE.initialize(open_sqlite(sqlite_path, create=True), CTX, clock=clk)
    with pytest.raises(E2EEError) as ei:
        e.create_invitation(lifetime_ms=100)
    assert ei.value.category is Category.INVALID_ARGUMENT
    assert e.list_invitations() == []


def test_F2_defer_without_result_and_after_pairing(mk):
    a, x = mk(), mk()
    inv = a.create_invitation()
    resp = x.accept_invitation(inv, a.identity_id)
    xrel = x.list_peers()[0].relationship_id
    env = x.seal(xrel, b"early").envelope
    d = a.defer(env)  # result is optional; classification comes from the bytes
    assert d.outcome is Outcome.PAIRING_DEFERRED and d.newly_stored
    assert a.defer(bytearray(env)).outcome is Outcome.PAIRING_DEFERRED  # dedup, bytes-like
    env2 = x.seal(xrel, b"later").envelope
    r2 = a.open(env2)
    a.complete_pairing(resp, x.identity_id)
    d2 = a.defer(env2, r2)  # relationship became ACTIVE between open and defer
    assert d2.outcome is Outcome.TRANSIENT and not d2.newly_stored
    assert a.open(env2).verified is not None


def test_F2_defer_rejects_wrong_recipient_and_tampered(mk):
    a, x, other = mk(), mk(), mk()
    inv = a.create_invitation()
    x.accept_invitation(inv, a.identity_id)
    env = x.seal(x.list_peers()[0].relationship_id, b"m").envelope
    good = a.open(env)
    tampered = env[:-1] + bytes([env[-1] ^ 1])
    assert a.defer(tampered, good).outcome is Outcome.PERMANENT_REJECT
    other_env = _unknown_rel_envelopes(other, 1)[0]
    assert a.defer(other_env, good).outcome is Outcome.PERMANENT_REJECT
    assert a.deferred_entries() == []


def test_F3_bytes_like_and_type_errors(paired):
    a, b, rel = paired
    env = a.seal(rel, b"hello").envelope
    assert b.open(memoryview(env)).verified is not None
    assert b.open(memoryview(bytearray(env))[0:len(env)]).verified is not None
    big = bytearray(b.limits.max_envelope + 1)
    r = b.open(big)
    assert (r.outcome, r.category) == (Outcome.PERMANENT_REJECT, Category.PAYLOAD_TOO_LARGE)
    for bad in (env.hex(), None, 123, [1, 2]):
        with pytest.raises(TypeError):
            b.open(bad)


def test_F5_refuses_group_readable_store(tmp_path, clock):
    p = str(tmp_path / "s.sqlite3")
    E2EE.initialize(SqliteStore(p, key_protector=InsecurePlaintextKeys(), create=True), CTX, clock=clock)
    os.chmod(p, 0o640)
    with pytest.raises(E2EEError) as ei:
        SqliteStore(p, key_protector=InsecurePlaintextKeys())
    assert ei.value.category is Category.INVALID_ARGUMENT
    os.chmod(p, 0o600)
    assert E2EE.load(SqliteStore(p, key_protector=InsecurePlaintextKeys()), clock=clock)


def test_F6_reset_with_aes_protector_leaves_no_old_wrapped_key(sqlite_path, clock):
    import glob
    wrap = os.urandom(32)
    st = SqliteStore(sqlite_path, key_protector=AesGcmKeyProtector(lambda: wrap), create=True)
    e = E2EE.initialize(st, CTX, clock=clock)
    c = sqlite3.connect(sqlite_path)
    blobs = c.execute("SELECT x25519_private, ed25519_seed FROM identity").fetchone()
    c.close()
    e.reset_identity()
    for f in glob.glob(sqlite_path + "*"):
        data = open(f, "rb").read()
        assert blobs[0] not in data and blobs[1] not in data, f


def test_F7_inner_message_repr_hides_plaintext(paired):
    a, b, rel = paired
    secret = b"TOP-SECRET-PAYLOAD-123"
    signed = a.seal(rel, secret).signed_message
    inner = wire.parse_signed_message(signed, max_payload=1 << 20, max_signed=1 << 21)
    text = repr(inner) + str(inner)
    for needle in (secret.decode(), repr(secret), secret.hex(), repr(inner.signed_bytes[:16])[2:-1]):
        assert needle not in text
    assert inner.message_id.hex() in text or repr(inner.message_id) in text


def test_F8_wrong_key_is_transient_tamper_is_corrupt(sqlite_path, clock):
    wrap = os.urandom(32)
    st = SqliteStore(sqlite_path, key_protector=AesGcmKeyProtector(lambda: wrap), create=True)
    e = E2EE.initialize(st, CTX, clock=clock)
    with pytest.raises(E2EEError) as ei:
        E2EE.load(SqliteStore(sqlite_path, key_protector=AesGcmKeyProtector(lambda: os.urandom(32))), clock=clock)
    assert ei.value.category is Category.KEY_UNAVAILABLE and ei.value.outcome is Outcome.TRANSIENT

    def unavailable():
        raise OSError("keyring locked")
    with pytest.raises(E2EEError) as ei:
        E2EE.load(SqliteStore(sqlite_path, key_protector=AesGcmKeyProtector(unavailable)), clock=clock)
    assert ei.value.category is Category.KEY_UNAVAILABLE
    # right key, tampered wrapped private key -> STATE_CORRUPT (terminal)
    c = sqlite3.connect(sqlite_path)
    (seed,) = c.execute("SELECT ed25519_seed FROM identity").fetchone()
    c.execute("UPDATE identity SET ed25519_seed=?", (seed[:-1] + bytes([seed[-1] ^ 1]),))
    c.commit()
    c.close()
    with pytest.raises(E2EEError) as ei:
        E2EE.load(SqliteStore(sqlite_path, key_protector=AesGcmKeyProtector(lambda: wrap)), clock=clock)
    assert ei.value.category is Category.STATE_CORRUPT
    assert e.identity_id  # original engine object unaffected


def test_F8_key_check_survives_reset(sqlite_path, clock):
    wrap = os.urandom(32)
    e = E2EE.initialize(SqliteStore(sqlite_path, key_protector=AesGcmKeyProtector(lambda: wrap), create=True),
                        CTX, clock=clock)
    e.reset_identity()
    st = SqliteStore(sqlite_path, key_protector=AesGcmKeyProtector(lambda: wrap))
    assert E2EE.load(st, clock=clock).identity_id == e.identity_id
    with pytest.raises(E2EEError) as ei:
        E2EE.load(SqliteStore(sqlite_path, key_protector=AesGcmKeyProtector(lambda: os.urandom(32))), clock=clock)
    assert ei.value.category is Category.KEY_UNAVAILABLE


# --------------------------------------------------------------------------------------
# Lead addendum
# --------------------------------------------------------------------------------------

def test_R5_receive_path_does_not_advance_clock_mark(sqlite_path):
    clk = ManualClock(T0, monotonic_domain="boot-1")
    recv = E2EE.initialize(open_sqlite(sqlite_path, create=True), CTX, clock=clk)
    recv.create_invitation()
    hw0 = _clock_row(sqlite_path, recv.identity_id)[0]
    envs = _unknown_rel_envelopes(recv, 2)
    clk.set(T0 + 3600_000)  # clock briefly one hour ahead
    r = recv.open(envs[0])
    assert r.outcome is Outcome.PAIRING_DEFERRED
    assert recv.defer(envs[0], r).newly_stored
    assert _clock_row(sqlite_path, recv.identity_id)[0] == hw0  # compared, never advanced
    clk.set(T0 + 1000)  # clock corrected
    assert recv.open(envs[1]).outcome is Outcome.PAIRING_DEFERRED
    recv.create_invitation()  # not blocked by a ratcheted mark
    assert [i.state for i in recv.list_invitations()] == ["PENDING", "PENDING"]
    assert not _clock_row(sqlite_path, recv.identity_id)[1]


def test_R5_receive_path_still_detects_rollback_below_mark(sqlite_path):
    clk = ManualClock(T0, monotonic_domain="boot-1")
    recv = E2EE.initialize(open_sqlite(sqlite_path, create=True), CTX, clock=clk)
    recv.create_invitation()
    clk.set(T0 - 60_000)
    r = recv.open(_unknown_rel_envelopes(recv, 1)[0])
    assert r.outcome is Outcome.PERMANENT_REJECT
    assert _clock_row(sqlite_path, recv.identity_id)[1] == 1


def test_R6_verified_message_is_immutable(paired):
    import copy
    import pickle
    a, b, rel = paired
    v = b.open(a.seal(rel, b"m").envelope).verified
    before = (v.replay_key, v.content_digest, v.payload, v.signed_message)
    for attr in ("relationship_id", "sender_identity_id", "message_id", "content_digest", "local_identity_id",
                 "_payload", "_signed", "context", "payload", "replay_key", "new_attr"):
        with pytest.raises(AttributeError):
            setattr(v, attr, b"\x00" * 32)
        with pytest.raises(AttributeError):
            delattr(v, attr)
    with pytest.raises(TypeError):
        VerifiedMessage(object(), local_identity_id=b"", relationship_id=b"", sender_identity_id=b"",
                        recipient_identity_id=b"", message_id=b"", context="", content_digest=b"", payload=b"",
                        signed=b"")
    for f in (pickle.dumps, copy.copy, copy.deepcopy):
        with pytest.raises(TypeError):
            f(v)
    assert not hasattr(v, "__dict__")
    assert all(isinstance(x, bytes) for x in (v.relationship_id, v.sender_identity_id, v.message_id,
                                               v.content_digest, v.payload, v.signed_message))
    assert (v.replay_key, v.content_digest, v.payload, v.signed_message) == before
    assert b.accept_verified(v).outcome is Outcome.ACCEPTED
    assert b.accept_verified(v).outcome is Outcome.DUPLICATE


def test_R7_transient_during_reprocess_keeps_custody(mk, monkeypatch):
    from arqs_e2ee.errors import StorageError
    a, x = mk(), mk()
    inv = a.create_invitation()
    resp = x.accept_invitation(inv, a.identity_id)
    xrel = x.list_peers()[0].relationship_id
    env = x.seal(xrel, b"early").envelope
    assert a.defer(env, a.open(env)).newly_stored
    other = _unknown_rel_envelopes(a, 1)[0]
    assert a.defer(other, a.open(other)).newly_stored
    entries = a.deferred_entries()
    assert len(entries) == 2

    def transient(*_a, **_k):
        raise StorageError("injected busy store")

    # TRANSIENT on the unknown-relationship path (admission) and on the known path (lookup)
    monkeypatch.setattr(E2EE, "_admission_in_txn", transient)
    items = a.reprocess_deferred()
    assert {i.result.outcome for i in items} == {Outcome.TRANSIENT}
    assert a.deferred_entries() == entries
    monkeypatch.undo()
    a.complete_pairing(resp, x.identity_id)
    monkeypatch.setattr(E2EE, "_decrypt", transient)
    items = a.reprocess_deferred()
    assert {i.result.outcome for i in items} == {Outcome.TRANSIENT}
    assert a.deferred_entries() == entries  # including after the final GC/sweep
    monkeypatch.undo()
    items = {i.envelope: i.result for i in a.reprocess_deferred()}
    assert items[env].verified is not None
    assert a.accept_verified(items[env].verified).outcome is Outcome.ACCEPTED
    assert a.release_deferred(env)
