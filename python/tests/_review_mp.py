"""Multi-process helpers for the PYR-F1 regression tests (spawn start method).

Also runnable directly as a stand-alone repro: ``python tests/_review_mp.py``.
"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from arqs_e2ee import E2EE, InsecurePlaintextKeys, SqliteStore, SystemClock, crypto, wire  # noqa: E402

CTX = "org.example.test"


def unknown_rel_envelopes(receiver, n, context=CTX):
    """Envelopes that pass every section 8.2.1 check at ``receiver`` (unknown relationship):
    an attacker only needs the receiver's public invitation."""
    out = []
    for _ in range(n):
        snd = crypto.SigningKey.generate()
        sender_id = wire.Identity(crypto.KemPrivateKey.generate().public, snd.public).identity_id
        inner = wire.message_payload(context, crypto.random_bytes(32), sender_id, receiver.identity_id,
                                     crypto.random_bytes(16), b"x")
        signed = wire.sign1(inner, snd)
        enc_ct = crypto.hpke_seal(receiver.public_identity().x25519_public,
                                  wire.hpke_info(receiver.identity_id), signed)
        out.append(wire.encode_envelope(receiver.identity_id, enc_ct))
    return out


def open_worker(path, envs, k, n, stop_wall, with_invitations=False):
    """Process unknown-relationship envelopes (and optionally create invitations) until
    ``stop_wall``, with the real system clock. Returns the outcomes seen."""
    eng = E2EE.load(SqliteStore(path, key_protector=InsecurePlaintextKeys()), clock=SystemClock())
    seen = set()
    i = k
    while time.time() < stop_wall:
        seen.add(eng.open(envs[i % len(envs)]).outcome.value)
        if with_invitations and i % 7 == k:
            try:
                eng.create_invitation()
                seen.add("invite-ok")
            except Exception as e:  # noqa: BLE001
                seen.add("invite:" + getattr(getattr(e, "category", None), "value", type(e).__name__))
        i += n
    return sorted(seen)


if __name__ == "__main__":
    import multiprocessing as mp
    import sqlite3
    import tempfile
    d = tempfile.mkdtemp()
    path = os.path.join(d, "s.sqlite3")
    recv = E2EE.initialize(SqliteStore(path, key_protector=InsecurePlaintextKeys(), create=True), CTX,
                           clock=SystemClock())
    recv.create_invitation()
    envs = unknown_rel_envelopes(recv, 32)
    stop = time.time() + 5
    ctx = mp.get_context("spawn")
    with ctx.Pool(4) as pool:
        print(pool.starmap(open_worker, [(path, envs, k, 4, stop) for k in range(4)]))
    c = sqlite3.connect(path)
    print("unreliable:", c.execute("SELECT unreliable FROM clock_state").fetchone()[0],
          "invitations:", c.execute("SELECT state, reason FROM invitation").fetchall())
