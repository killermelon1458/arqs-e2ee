"""Interoperability test CLI (docs/INTEROP_CLI.md). TEST-ONLY: keys are stored UNENCRYPTED.

    python -m arqs_e2ee.cli --store DIR <command> ...
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import tempfile

from . import crypto
from .api import E2EE, peers_json
from .clock import ManualClock, SystemClock
from .errors import Category, E2EEError, Outcome
from .store import InsecurePlaintextKeys, SqliteStore

MARKER = "TEST-ONLY-INSECURE"
DB_NAME = "state.sqlite3"
_MARKER_TEXT = (
    "This directory is an ARQS E2EE TEST-ONLY store created by the interop CLI.\n"
    "Private keys are stored UNENCRYPTED. Never use it for real data.\n"
)
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")
_INBOX_SQL = "CREATE TABLE IF NOT EXISTS cli_inbox (message_key BLOB PRIMARY KEY, payload BLOB NOT NULL)"


class UsageError(Exception):
    pass


_OPEN_STORES: list[SqliteStore] = []


def _clock():
    v = os.environ.get("ARQS_E2EE_TEST_NOW_EPOCH_MS")
    if v is None:
        return SystemClock()
    if not re.fullmatch(r"[0-9]{1,19}", v):
        raise UsageError("ARQS_E2EE_TEST_NOW_EPOCH_MS must be a non-negative integer")
    return ManualClock(int(v))  # no monotonic evidence under the test clock


def _hex32(s: str, what: str) -> bytes:
    if not _HEX64.fullmatch(s):
        raise UsageError(f"{what} must be 64 hex characters")
    return bytes.fromhex(s)


def _out(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")


def _open_store(d: str) -> SqliteStore:
    if not d:
        raise UsageError("--store is required")
    if not os.path.isfile(os.path.join(d, MARKER)) or not os.path.isfile(os.path.join(d, DB_NAME)):
        raise UsageError("store does not exist (run init)")
    st = SqliteStore(os.path.join(d, DB_NAME), key_protector=InsecurePlaintextKeys())
    _OPEN_STORES.append(st)
    return st


def _close_stores() -> None:
    """Close (and so checkpoint) every store before exit: the directory is then a complete,
    self-contained, relocatable copy (INTEROP_CLI rev 2). Paths are never stored inside."""
    while _OPEN_STORES:
        st = _OPEN_STORES.pop()
        try:
            st.close()
        except Exception:  # noqa: BLE001 - best effort; the data is already committed
            pass


def _engine(d: str) -> E2EE:
    return E2EE.load(_open_store(d), clock=_clock())


def cmd_init(a) -> int:  # noqa: ANN001
    d = a.store
    if not d:
        raise UsageError("--store is required")
    d = os.path.abspath(d)
    if os.path.exists(d) and (not os.path.isdir(d) or os.listdir(d)):
        raise UsageError("store already exists")
    parent = os.path.dirname(d)
    os.makedirs(parent, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix=".arqs-e2ee-init-", dir=parent)
    try:
        with open(os.path.join(tmp, MARKER), "w", encoding="ascii") as f:
            f.write(_MARKER_TEXT)
        store = SqliteStore(os.path.join(tmp, DB_NAME), key_protector=InsecurePlaintextKeys(), create=True)
        eng = E2EE.initialize(store, a.context, clock=_clock())
        info = eng.public_identity().as_json()
        store.close()
        if os.path.isdir(d):
            os.rmdir(d)  # empty directory only
        os.rename(tmp, d)  # atomic publication of the complete store
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    _out(info)
    return 0


def cmd_identity(a) -> int:  # noqa: ANN001
    _out(_engine(a.store).public_identity().as_json())
    return 0


def cmd_invite(a) -> int:  # noqa: ANN001
    lifetime = None
    if a.lifetime_seconds is not None:
        if a.lifetime_seconds <= 0 or a.lifetime_seconds > (2**63 - 1) // 1000:
            raise UsageError("--lifetime-seconds must be a positive finite duration")
        lifetime = a.lifetime_seconds * 1000
    sys.stdout.write(_engine(a.store).create_invitation(lifetime) + "\n")
    return 0


def cmd_cancel(a) -> int:  # noqa: ANN001
    inv = _hex32(a.invitation_id, "INVITATION_ID_HEX")
    st = _engine(a.store).cancel_invitation(inv)
    _out({"invitation_id": inv.hex(), "state": st})
    return 0


def cmd_ack_clock(a) -> int:  # noqa: ANN001
    n = _engine(a.store).acknowledge_clock_correction()
    _out({"ok": True, "retired_invitations": n})
    return 0


def cmd_inspect(a) -> int:  # noqa: ANN001
    eng = _engine(a.store)
    try:
        r = eng.inspect_artifact(a.text)
    except E2EEError as e:
        _out({"valid": False, "category": e.category.value})
        return 2
    _out({"kind": r.kind, "valid": True, "identity_id": r.identity_id.hex(), "invitation_id": r.invitation_id.hex(),
          "context": r.context})
    return 0


def cmd_accept(a) -> int:  # noqa: ANN001
    approve = _hex32(a.approve, "--approve")
    rep = _hex32(a.replace, "--replace") if a.replace else None
    sys.stdout.write(_engine(a.store).accept_invitation(a.text, approve, rep) + "\n")
    return 0


def cmd_complete(a) -> int:  # noqa: ANN001
    approve = _hex32(a.approve, "--approve")
    rep = _hex32(a.replace, "--replace") if a.replace else None
    r = _engine(a.store).complete_pairing(a.text, approve, rep)
    _out({"relationship_id": r.relationship_id.hex(), "peer_identity_id": r.peer_identity_id.hex()})
    return 0


def cmd_peers(a) -> int:  # noqa: ANN001
    _out({"relationships": peers_json(_engine(a.store).list_peers())})
    return 0


def cmd_revoke(a) -> int:  # noqa: ANN001
    rid = _hex32(a.relationship_id, "RELATIONSHIP_ID_HEX")
    st = _engine(a.store).revoke_relationship(rid)
    _out({"relationship_id": rid.hex(), "state": st})
    return 0


def cmd_seal(a) -> int:  # noqa: ANN001
    rid = _hex32(a.relationship_id, "RELATIONSHIP_ID_HEX")
    eng = _engine(a.store)
    with open(a.in_file, "rb") as f:
        payload = f.read(eng.limits.max_payload + 1)
    s = eng.seal(rid, payload)
    _write_atomic(a.out_file, s.envelope)
    _out({"message_id": s.message_id.hex()})
    return 0


def _write_atomic(path: str, data: bytes) -> None:
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".arqs-e2ee-", dir=d)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _exit_for(outcome: Outcome) -> int:
    if outcome in (Outcome.ACCEPTED, Outcome.DUPLICATE):
        return 0
    if outcome is Outcome.TRANSIENT:
        return 1
    return 2  # PERMANENT_REJECT, PAIRING_DEFERRED, IDENTITY_UNAVAILABLE


def cmd_open(a) -> int:  # noqa: ANN001
    """open + transactional acceptance. The CLI takes no custody of deferred envelopes."""
    eng = _engine(a.store)
    with open(a.in_file, "rb") as f:
        data = f.read(eng.limits.max_envelope + 1)  # bounded read; oversize is rejected by open
    r = eng.open(data)
    if r.verified is None:
        _out({"outcome": r.outcome.value, "category": r.category.value if r.category else None})
        return _exit_for(r.outcome)
    v = r.verified
    store = eng._store  # noqa: SLF001 - CLI owns its store
    conn = store._connection()  # noqa: SLF001
    conn.execute(_INBOX_SQL)
    key = b"".join(v.replay_key)

    def write_inbox(c, ver):  # noqa: ANN001
        c.execute("INSERT INTO cli_inbox VALUES (?,?)", (key, ver.payload))

    res = eng.accept_verified(v, write_inbox)
    # IDs are printed because the signature verified under the pinned key (any outcome).
    out = {"outcome": res.outcome.value,
           "category": None if res.outcome in (Outcome.ACCEPTED, Outcome.DUPLICATE) or res.category is None
           else res.category.value,
           "relationship_id": v.relationship_id.hex(), "sender_identity_id": v.sender_identity_id.hex(),
           "message_id": v.message_id.hex()}
    if res.outcome is Outcome.ACCEPTED:
        row = conn.execute("SELECT payload FROM cli_inbox WHERE message_key=?", (key,)).fetchone()
        _write_atomic(a.out_file, row[0])
    _out(out)
    return _exit_for(res.outcome)


def cmd_verify_vectors(a) -> int:  # noqa: ANN001
    """Needs no store (any --store given is ignored)."""
    from .vectors import verify_directory

    if not os.path.isdir(a.dir):
        raise UsageError("DIR is not a directory")
    summary = verify_directory(a.dir)
    _out(summary)
    return 0 if summary["failed"] == 0 and summary["files"] else 2


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--store", default=argparse.SUPPRESS, help="TEST-ONLY store directory")
    p = argparse.ArgumentParser(prog="arqs-e2ee-test-cli", parents=[common],
                                description="ARQS E2EE V1 interop test CLI (TEST-ONLY, unencrypted keys)")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name, fn, **kw):  # noqa: ANN001, ANN202
        sp = sub.add_parser(name, parents=[common], **kw)
        sp.set_defaults(fn=fn)
        return sp

    add("init", cmd_init).add_argument("--context", required=True)
    add("identity", cmd_identity)
    add("invite", cmd_invite).add_argument("--lifetime-seconds", type=int)
    add("cancel-invitation", cmd_cancel).add_argument("invitation_id")
    add("acknowledge-clock", cmd_ack_clock)
    add("inspect", cmd_inspect).add_argument("text")
    for name, fn in (("accept", cmd_accept), ("complete", cmd_complete)):
        sp = add(name, fn)
        sp.add_argument("text")
        sp.add_argument("--approve", required=True)
        sp.add_argument("--replace")
    add("peers", cmd_peers)
    add("revoke", cmd_revoke).add_argument("relationship_id")
    sp = add("seal", cmd_seal)
    sp.add_argument("relationship_id")
    sp.add_argument("in_file")
    sp.add_argument("out_file")
    sp = add("open", cmd_open)
    sp.add_argument("in_file")
    sp.add_argument("out_file")
    add("verify-vectors", cmd_verify_vectors).add_argument("dir")
    return p


def main(argv: list[str] | None = None) -> int:
    p = build_parser()
    try:
        a = p.parse_args(argv)
    except SystemExit as e:
        return 1 if e.code not in (0, None) else 0
    if not hasattr(a, "store"):
        a.store = None
    try:
        try:
            return a.fn(a)
        finally:
            _close_stores()
    except UsageError as e:
        sys.stderr.write(f"usage error: {e}\n")
        return 1
    except E2EEError as e:
        if e.category in (Category.INVALID_ARGUMENT,):
            sys.stderr.write(f"usage error: {e.category.value}\n")
            return 1
        if e.category in (Category.STORAGE_FAILURE, Category.STATE_CORRUPT, Category.NOT_INITIALIZED):
            sys.stderr.write(f"failure: {e.category.value}\n")
            return 1
        if e.outcome is Outcome.TRANSIENT:
            sys.stderr.write(f"failure: {e.category.value}\n")
            return 1
        _out({"outcome": e.outcome.value, "category": e.category.value})
        return 2
    except OSError as e:
        sys.stderr.write(f"failure: {type(e).__name__}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
