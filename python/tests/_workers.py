"""Top-level worker functions for multiprocessing tests (spawn start method)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from arqs_e2ee import E2EE, InsecurePlaintextKeys, ManualClock, SqliteStore  # noqa: E402

INBOX = "CREATE TABLE IF NOT EXISTS app_inbox (n INTEGER PRIMARY KEY AUTOINCREMENT, message_id BLOB, payload BLOB)"


def _engine(path, now):
    return E2EE.load(SqliteStore(path, key_protector=InsecurePlaintextKeys()), clock=ManualClock(now))


def inbox_writer(conn, v):
    conn.execute(INBOX)
    conn.execute("INSERT INTO app_inbox (message_id, payload) VALUES (?,?)", (v.message_id, v.payload))


def accept_worker(path, now, envelope, start_evt):
    eng = _engine(path, now)
    r = eng.open(envelope)
    start_evt.wait()
    return eng.accept_verified(r.verified, inbox_writer).outcome.value


def crash_inside_transaction(path, now, envelope):
    eng = _engine(path, now)
    v = eng.open(envelope).verified

    def writer(conn, ver):
        inbox_writer(conn, ver)
        os._exit(17)  # process dies after replay insert + inbox write, before commit

    eng.accept_verified(v, writer)
    os._exit(0)


def crash_after_commit(path, now, envelope):
    eng = _engine(path, now)
    v = eng.open(envelope).verified
    res = eng.accept_verified(v, inbox_writer)
    assert res.outcome.value == "ACCEPTED"
    os._exit(18)  # crash before the transport ACK
