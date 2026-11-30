"""Multi-process variant of F1 (run directly: python tests/_review_mp.py)."""
import multiprocessing as mp
import os
import sqlite3
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from arqs_e2ee import E2EE, InsecurePlaintextKeys, SqliteStore, SystemClock  # noqa: E402


def worker(path, envs, k, n, stop):
    eng = E2EE.load(SqliteStore(path, key_protector=InsecurePlaintextKeys()), clock=SystemClock())
    i = k
    while time.time() < stop:
        eng.open(envs[i % len(envs)])
        i += n


if __name__ == "__main__":
    from test_review_adversarial import _unknown_rel_envelopes
    from conftest import CTX
    d = tempfile.mkdtemp()
    path = os.path.join(d, "s.sqlite3")
    recv = E2EE.initialize(SqliteStore(path, key_protector=InsecurePlaintextKeys(), create=True), CTX,
                           clock=SystemClock())
    recv.create_invitation()
    envs = _unknown_rel_envelopes(recv, 32)
    stop = time.time() + 5
    ctx = mp.get_context("spawn")
    ps = [ctx.Process(target=worker, args=(path, envs, k, 4, stop)) for k in range(4)]
    t0 = time.time()
    for p in ps:
        p.start()
    for p in ps:
        p.join()
    c = sqlite3.connect(path)
    print("unreliable:", c.execute("SELECT unreliable FROM clock_state").fetchone()[0],
          "invitations:", c.execute("SELECT state, reason FROM invitation").fetchall())
