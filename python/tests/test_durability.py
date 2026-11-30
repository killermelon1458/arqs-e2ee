"""Crash consistency, restart, corruption, key protection, storage exhaustion, identity reset."""
import multiprocessing as mp
import os
import sqlite3

import pytest

import _workers
from arqs_e2ee import (AesGcmKeyProtector, Category, E2EE, E2EEError, InMemoryTestStore, InsecurePlaintextKeys,
                       Outcome, SqliteStore)
from conftest import CTX, T0, open_sqlite, pair


@pytest.fixture
def durable_pair(tmp_path, clock, mk):
    path = str(tmp_path / "b.db")
    b = E2EE.initialize(open_sqlite(path, create=True), CTX, clock=clock)
    a = mk()
    rel = pair(a, b)
    b._store.close()
    return a, path, rel


def run_child(fn, *args):
    p = mp.get_context("spawn").Process(target=fn, args=args)
    p.start()
    p.join(60)
    return p.exitcode


def counts(path):
    c = sqlite3.connect(path)
    c.execute(_workers.INBOX)
    r = (c.execute("SELECT COUNT(*) FROM replay").fetchone()[0], c.execute("SELECT COUNT(*) FROM app_inbox").fetchone()[0])
    c.close()
    return r


def test_process_crash_before_commit_retry_is_new(durable_pair):
    a, path, rel = durable_pair
    s = a.seal(rel, b"crash-before")
    assert run_child(_workers.crash_inside_transaction, path, T0, s.envelope) == 17
    assert counts(path) == (0, 0)
    b = _workers._engine(path, T0)
    assert b.accept_verified(b.open(s.envelope).verified, _workers.inbox_writer).outcome is Outcome.ACCEPTED
    assert counts(path) == (1, 1)


def test_process_crash_after_commit_before_ack_retry_is_duplicate(durable_pair):
    a, path, rel = durable_pair
    s = a.seal(rel, b"crash-after")
    assert run_child(_workers.crash_after_commit, path, T0, s.envelope) == 18
    b = _workers._engine(path, T0)
    assert b.accept_verified(b.open(s.envelope).verified, _workers.inbox_writer).outcome is Outcome.DUPLICATE
    assert counts(path) == (1, 1)  # ACK loss: no repeated application write


def test_fault_injection_points(durable_pair):
    a, path, rel = durable_pair
    b = _workers._engine(path, T0)

    class Boom(Exception):
        pass

    for point in ("after_inbox_write", "before_commit"):
        s = a.seal(rel, point.encode())
        v = b.open(s.envelope).verified
        b._store.fault_hook = lambda p, pt=point: (_ for _ in ()).throw(Boom()) if p == pt else None
        with pytest.raises(Boom):
            b.accept_verified(v, _workers.inbox_writer)
        b._store.fault_hook = None
        assert b.accept_verified(v, _workers.inbox_writer).outcome is Outcome.ACCEPTED
    assert counts(path) == (2, 2)


def test_busy_store_is_transient(durable_pair):
    a, path, rel = durable_pair
    b = _workers._engine(path, T0)
    v = b.open(a.seal(rel, b"busy").envelope).verified
    blocker = sqlite3.connect(path, isolation_level=None)
    blocker.execute("BEGIN IMMEDIATE")
    b._store._connection().execute("PRAGMA busy_timeout=50")
    res = b.accept_verified(v)
    assert (res.outcome, res.category) == (Outcome.TRANSIENT, Category.STORAGE_FAILURE)
    blocker.execute("ROLLBACK")
    assert b.accept_verified(v).outcome is Outcome.ACCEPTED


def test_storage_exhaustion_no_partial_acceptance(durable_pair):
    a, path, rel = durable_pair
    b = _workers._engine(path, T0)
    conn = b._store._connection()
    conn.execute(_workers.INBOX)
    (pages,) = conn.execute("PRAGMA page_count").fetchone()
    conn.execute(f"PRAGMA max_page_count={pages + 3}")
    results = []
    for i in range(40):
        v = b.open(a.seal(rel, os.urandom(3000)).envelope).verified
        results.append(b.accept_verified(v, _workers.inbox_writer))
    assert any(r.outcome is Outcome.TRANSIENT for r in results)
    accepted = sum(r.outcome is Outcome.ACCEPTED for r in results)
    assert counts(path) == (accepted, accepted)


def test_restart_loads_same_identity_and_state(durable_pair, clock):
    a, path, rel = durable_pair
    b1 = E2EE.load(open_sqlite(path), clock=clock)
    b2 = E2EE.load(open_sqlite(path), clock=clock)
    assert b1.public_identity() == b2.public_identity()
    s = a.seal(rel, b"after restart")
    assert b2.accept_verified(b2.open(s.envelope).verified).outcome is Outcome.ACCEPTED


def test_corruption_never_regenerates(durable_pair, clock):
    a, path, rel = durable_pair
    c = sqlite3.connect(path, isolation_level=None)
    (seed,) = c.execute("SELECT ed25519_seed FROM identity").fetchone()
    c.execute("UPDATE identity SET ed25519_seed=?", (bytes(32),))
    with pytest.raises(E2EEError) as ei:
        E2EE.load(open_sqlite(path), clock=clock)
    assert ei.value.category == Category.STATE_CORRUPT
    c.execute("UPDATE identity SET ed25519_seed=?", (seed,))
    c.execute("DELETE FROM identity")
    with pytest.raises(E2EEError) as ei:
        E2EE.load(open_sqlite(path), clock=clock)
    assert ei.value.category == Category.STATE_CORRUPT  # trust state present without identity
    with pytest.raises(E2EEError) as ei:
        E2EE.initialize(open_sqlite(path), CTX, clock=clock)
    assert ei.value.category == Category.STATE_CORRUPT  # no silent regeneration over old trust state


def test_initialize_refuses_existing_and_load_requires_existing(tmp_path, clock):
    p = str(tmp_path / "x.db")
    with pytest.raises(E2EEError) as ei:
        SqliteStore(p, key_protector=InsecurePlaintextKeys())
    assert ei.value.category == Category.NOT_INITIALIZED
    st = open_sqlite(p, create=True)
    with pytest.raises(E2EEError) as ei:
        E2EE.load(st, clock=clock)
    assert ei.value.category == Category.NOT_INITIALIZED
    E2EE.initialize(st, CTX, clock=clock)
    with pytest.raises(E2EEError) as ei:
        E2EE.initialize(st, CTX, clock=clock)
    assert ei.value.category == Category.IDENTITY_EXISTS


def test_not_a_database_is_corrupt(tmp_path):
    p = tmp_path / "junk.db"
    p.write_bytes(b"not a database" * 100)
    p.chmod(0o600)  # group/other-readable store files are refused before opening (PYR-F5)
    with pytest.raises(E2EEError) as ei:
        SqliteStore(str(p), key_protector=InsecurePlaintextKeys())
    assert ei.value.category == Category.STATE_CORRUPT


def test_key_protector_selection_and_aes_gcm(tmp_path, clock):
    p = str(tmp_path / "k.db")
    wrap = os.urandom(32)
    st = SqliteStore(p, key_protector=AesGcmKeyProtector(lambda: wrap), create=True)
    e = E2EE.initialize(st, CTX, clock=clock)
    raw = sqlite3.connect(p).execute("SELECT x25519_private, ed25519_seed FROM identity").fetchone()
    assert e._kem.raw_bytes() not in raw[0] and e._sig.seed_bytes() not in raw[1]
    assert E2EE.load(SqliteStore(p, key_protector=AesGcmKeyProtector(lambda: wrap)), clock=clock).identity_id == e.identity_id
    with pytest.raises(E2EEError) as ei:
        SqliteStore(p, key_protector=InsecurePlaintextKeys())
    assert ei.value.category == Category.STATE_CORRUPT
    with pytest.raises(E2EEError) as ei:
        E2EE.load(SqliteStore(p, key_protector=AesGcmKeyProtector(lambda: os.urandom(32))), clock=clock)
    # wrong wrapping key: detected by the key-check value, transient (PYR-F8)
    assert ei.value.category == Category.KEY_UNAVAILABLE and ei.value.outcome is Outcome.TRANSIENT

    def unavailable():
        raise OSError("keyring locked")

    with pytest.raises(E2EEError) as ei:
        E2EE.load(SqliteStore(p, key_protector=AesGcmKeyProtector(unavailable)), clock=clock)
    assert ei.value.category == Category.KEY_UNAVAILABLE and ei.value.outcome is Outcome.TRANSIENT
    with pytest.raises(E2EEError):
        SqliteStore(p, key_protector=None)
    # wrapped key bound to its record: swapping the two wrapped blobs fails authentication
    c = sqlite3.connect(p, isolation_level=None)
    c.execute("UPDATE identity SET x25519_private=ed25519_seed, ed25519_seed=x25519_private")
    with pytest.raises(E2EEError) as ei:
        E2EE.load(SqliteStore(p, key_protector=AesGcmKeyProtector(lambda: wrap)), clock=clock)
    assert ei.value.category == Category.STATE_CORRUPT


def test_identity_reset_disables_old_state(mk, clock):
    a, b = mk(), mk()
    rel = pair(a, b)
    old_env = a.seal(rel, b"to old identity").envelope
    b.create_invitation()
    old_id = b.identity_id
    new_pub, revoked = b.reset_identity()
    assert revoked == [rel] and new_pub.identity_id != old_id
    assert b.list_peers() == []  # scoped to the new identity
    r = b.open(old_env)
    assert (r.outcome, r.category) == (Outcome.PERMANENT_REJECT, Category.WRONG_RECIPIENT)
    conn = b._store._connection()
    assert conn.execute("SELECT state FROM relationship").fetchall() == [("REVOKED",)]
    assert conn.execute("SELECT state FROM invitation").fetchall() == [("CANCELLED",)]
    assert conn.execute("SELECT COUNT(*) FROM identity").fetchone() == (1,)
    # a stale handle bound to the old identity is refused
    stale = E2EE.__new__(E2EE)
    stale.__dict__.update(b.__dict__)
    stale._lid = old_id
    with pytest.raises(E2EEError) as ei:
        stale.list_peers()
    assert ei.value.category == Category.IDENTITY_UNAVAILABLE


def test_detected_state_rollback_disables_relationships(paired):
    a, b, rel = paired
    assert b.disable_all_relationships() == [rel]
    assert b.list_peers()[0].state == "REVOKED"


def test_in_memory_store_is_explicit_and_test_only():
    st = InMemoryTestStore()
    assert "TEST-ONLY" in repr(st)
    assert st.key_protector.name == "INSECURE-PLAINTEXT-TEST-ONLY"
