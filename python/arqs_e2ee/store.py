"""Transactional security-state storage (PROTOCOL_V1.md sections 9 and 11).

Two explicitly selected implementations share one relational schema:

* ``SqliteStore`` -- durable, stdlib ``sqlite3`` with real transactions (WAL,
  ``synchronous=FULL``, ``BEGIN IMMEDIATE`` for every state-changing operation).
  Applications may keep their own inbox tables in the same database file so that the
  replay insertion and the inbox write commit atomically (see ``E2EE.accept_verified``).
* ``InMemoryTestStore`` -- an in-memory SQLite database for tests only. It is never
  selected implicitly and is lost when the process exits.

Private keys at rest
--------------------
Private keys are passed through a ``KeyProtector`` chosen explicitly by the caller.
``InsecurePlaintextKeys`` stores them UNPROTECTED (test/development only; the store
records this choice and refuses to reopen with a different protector). Production
deployments must supply a protector backed by OS credential storage, e.g.
``AesGcmKeyProtector`` with a wrapping key obtained from a keyring/HSM. The protector
binds each wrapped key to its storage record via a label used as AEAD associated data.
A wrapped key-check constant (``meta`` row ``key_check``) lets a wrong wrapping key be
reported as KEY_UNAVAILABLE (transient) rather than STATE_CORRUPT (see ``E2EE.load``).

Files and deleted key material
------------------------------
``SqliteStore`` creates the database file with mode 0600 (SQLite gives ``-wal``/``-shm`` the
same mode) and, on POSIX, refuses to open a store whose database, ``-wal`` or ``-shm`` file is
accessible to group or others (INVALID_ARGUMENT; fix with ``chmod 600``). Every connection
sets ``PRAGMA secure_delete=ON`` so deleted rows (e.g. retired private keys) are zeroed in
database pages, and ``scrub_after_key_deletion`` truncates the WAL after an identity reset
(best effort: a concurrent reader can delay truncation until a later checkpoint). Copies in
filesystem free blocks, backups or snapshots are outside the library's control.
"""
from __future__ import annotations

import contextlib
import os
import sqlite3
import stat
import threading
from typing import Callable, Iterator, Protocol

from .errors import Category, E2EEError, StorageError

#: 2 (Draft Revision 5): ``deferred`` gains the monotonic anchor of first receipt (section 8.2 rule 7).
SCHEMA_VERSION = 2
_BUSY_TIMEOUT_MS = 5000

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS identity (
  slot INTEGER PRIMARY KEY CHECK (slot = 1),
  identity_id BLOB NOT NULL, x25519_public BLOB NOT NULL, ed25519_public BLOB NOT NULL,
  x25519_private BLOB NOT NULL, ed25519_seed BLOB NOT NULL,
  context TEXT NOT NULL, created_ms INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS retired_identity (
  identity_id BLOB PRIMARY KEY, context TEXT NOT NULL, retired_ms INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS clock_state (
  lid BLOB PRIMARY KEY, high_water_ms INTEGER NOT NULL, epoch INTEGER NOT NULL,
  unreliable INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS invitation (
  lid BLOB NOT NULL, invitation_id BLOB NOT NULL, signed BLOB NOT NULL, context TEXT NOT NULL,
  created_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL, lifetime_ms INTEGER NOT NULL,
  mono_domain TEXT, mono_created_ns INTEGER, epoch INTEGER NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('PENDING','CONSUMED','CANCELLED','EXPIRED')),
  reason TEXT, accepted_response BLOB, relationship_id BLOB,
  PRIMARY KEY (lid, invitation_id));
CREATE TABLE IF NOT EXISTS responder (
  lid BLOB NOT NULL, invitation_hash BLOB NOT NULL, initiator_identity_id BLOB NOT NULL,
  context TEXT NOT NULL, invitation_id BLOB NOT NULL, invitation BLOB NOT NULL,
  response BLOB NOT NULL, relationship_id BLOB NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('RESPONDED','REVOKED')),
  PRIMARY KEY (lid, invitation_hash),
  UNIQUE (lid, initiator_identity_id, context, invitation_id));
CREATE TABLE IF NOT EXISTS relationship (
  lid BLOB NOT NULL, relationship_id BLOB NOT NULL, peer_identity_id BLOB NOT NULL,
  peer_x25519 BLOB NOT NULL, peer_ed25519 BLOB NOT NULL, context TEXT NOT NULL,
  profile TEXT NOT NULL, role TEXT NOT NULL CHECK (role IN ('initiator','responder')),
  state TEXT NOT NULL CHECK (state IN ('ACTIVE','REVOKED')),
  created_ms INTEGER NOT NULL, reason TEXT,
  PRIMARY KEY (lid, relationship_id));
CREATE UNIQUE INDEX IF NOT EXISTS one_active_per_peer
  ON relationship (lid, peer_identity_id) WHERE state = 'ACTIVE';
CREATE TABLE IF NOT EXISTS replay (
  lid BLOB NOT NULL, relationship_id BLOB NOT NULL, sender_identity_id BLOB NOT NULL,
  message_id BLOB NOT NULL, digest BLOB NOT NULL,
  PRIMARY KEY (lid, relationship_id, sender_identity_id, message_id));
CREATE TABLE IF NOT EXISTS replay_conflict (
  lid BLOB NOT NULL, relationship_id BLOB NOT NULL, count INTEGER NOT NULL,
  PRIMARY KEY (lid, relationship_id));
CREATE TABLE IF NOT EXISTS deferred (
  lid BLOB NOT NULL, digest BLOB NOT NULL, ciphertext BLOB, size INTEGER NOT NULL,
  first_receipt_ms INTEGER NOT NULL, deadline_ms INTEGER NOT NULL,
  invitation_ids BLOB NOT NULL, terminal INTEGER NOT NULL DEFAULT 0,
  mono_domain TEXT, mono_receipt_ns INTEGER,
  PRIMARY KEY (lid, digest));
"""


class KeyProtector(Protocol):
    name: str

    def protect(self, plaintext: bytes, label: bytes) -> bytes: ...

    def unprotect(self, blob: bytes, label: bytes) -> bytes: ...


class InsecurePlaintextKeys:
    """Stores private keys UNPROTECTED. Test/development only; must be chosen explicitly."""

    name = "INSECURE-PLAINTEXT-TEST-ONLY"

    def protect(self, plaintext: bytes, label: bytes) -> bytes:
        return bytes(plaintext)

    def unprotect(self, blob: bytes, label: bytes) -> bytes:
        return bytes(blob)

    def __repr__(self) -> str:
        return "InsecurePlaintextKeys()"


class AesGcmKeyProtector:
    """Wraps private keys with AES-256-GCM under an application-supplied wrapping key.

    ``wrapping_key`` is a callable returning the 32-byte key (e.g. from an OS keyring);
    it is invoked per operation so the key need not stay resident. Raising from it is
    reported as KEY_UNAVAILABLE (transient). Fresh 96-bit random nonce per wrap; the
    storage label is authenticated as associated data.
    """

    name = "aes-256-gcm-wrap-v1"

    def __init__(self, wrapping_key: Callable[[], bytes]) -> None:
        self._get = wrapping_key

    def _aead(self):  # noqa: ANN202
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        try:
            k = self._get()
        except Exception:  # noqa: BLE001
            raise E2EEError(Category.KEY_UNAVAILABLE, "wrapping key unavailable") from None
        if not isinstance(k, bytes) or len(k) != 32:
            raise E2EEError(Category.KEY_UNAVAILABLE, "wrapping key invalid")
        return AESGCM(k)

    def protect(self, plaintext: bytes, label: bytes) -> bytes:
        nonce = os.urandom(12)
        return b"\x01" + nonce + self._aead().encrypt(nonce, plaintext, label)

    def unprotect(self, blob: bytes, label: bytes) -> bytes:
        from cryptography.exceptions import InvalidTag

        if len(blob) < 1 + 12 + 16 or blob[0] != 1:
            raise E2EEError(Category.STATE_CORRUPT, "wrapped key malformed")
        try:
            return self._aead().decrypt(blob[1:13], blob[13:], label)
        except InvalidTag:
            raise E2EEError(Category.STATE_CORRUPT, "wrapped key failed authentication") from None

    def __repr__(self) -> str:
        return "AesGcmKeyProtector(<wrapping key redacted>)"


def _translate(exc: BaseException) -> E2EEError:
    if isinstance(exc, E2EEError):
        return exc
    if isinstance(exc, sqlite3.OperationalError):
        return StorageError("storage busy or unavailable")
    if isinstance(exc, sqlite3.IntegrityError):
        return StorageError("storage constraint violation")
    if isinstance(exc, sqlite3.DatabaseError):
        return StorageError("storage corrupt", Category.STATE_CORRUPT)
    return StorageError("storage failure")


class Txn:
    """A live transaction. ``conn`` is the raw sqlite3 connection for application writes."""

    __slots__ = ("conn", "_post_commit")

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self._post_commit: list[Callable[[], None]] = []

    def q(self, sql: str, args: tuple = ()) -> list[tuple]:
        return self.conn.execute(sql, args).fetchall()

    def one(self, sql: str, args: tuple = ()) -> tuple | None:
        return self.conn.execute(sql, args).fetchone()

    def x(self, sql: str, args: tuple = ()) -> int:
        return self.conn.execute(sql, args).rowcount


class _SqlStoreBase:
    key_protector: KeyProtector
    #: Test-only fault injection hook: called with a point name inside transactions.
    fault_hook: Callable[[str], None] | None = None

    def _connection(self) -> sqlite3.Connection:  # pragma: no cover - abstract
        raise NotImplementedError

    @contextlib.contextmanager
    def _lock(self) -> Iterator[None]:
        yield

    def _init_schema(self, conn: sqlite3.Connection) -> None:
        conn.executescript(_SCHEMA)
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute("SELECT v FROM meta WHERE k='schema_version'").fetchone()
            if row is None:
                conn.execute("INSERT INTO meta VALUES ('schema_version', ?)", (str(SCHEMA_VERSION).encode(),))
                conn.execute("INSERT INTO meta VALUES ('key_protection', ?)", (self.key_protector.name.encode(),))
            else:
                if row[0] == b"1":
                    # 1 -> 2: existing entries get no anchor (NULL); they end by wall-clock evidence
                    # only, or at once while the wall clock is unusable (section 8.2 rule 7).
                    cols = {r[1] for r in conn.execute("PRAGMA table_info(deferred)")}
                    if "mono_domain" not in cols:
                        conn.execute("ALTER TABLE deferred ADD COLUMN mono_domain TEXT")
                    if "mono_receipt_ns" not in cols:
                        conn.execute("ALTER TABLE deferred ADD COLUMN mono_receipt_ns INTEGER")
                    conn.execute("UPDATE meta SET v=? WHERE k='schema_version'", (str(SCHEMA_VERSION).encode(),))
                elif row[0] != str(SCHEMA_VERSION).encode():
                    raise E2EEError(Category.STATE_CORRUPT, "unsupported store schema version")
                kp = conn.execute("SELECT v FROM meta WHERE k='key_protection'").fetchone()
                if kp is None or kp[0] != self.key_protector.name.encode():
                    raise E2EEError(Category.STATE_CORRUPT, "key protector differs from the one recorded in the store")
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise

    def scrub_after_key_deletion(self) -> None:
        """Remove older page images of deleted key material from journal files (best effort)."""

    def fault(self, point: str) -> None:
        if self.fault_hook is not None:
            self.fault_hook(point)

    @contextlib.contextmanager
    def transaction(self, write: bool = True) -> Iterator[Txn]:
        """Run a transaction. Writes use BEGIN IMMEDIATE (serialised compare-and-set)."""
        with self._lock():
            try:
                conn = self._connection()
                conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            except BaseException as e:  # noqa: BLE001
                raise _translate(e) from None
            t = Txn(conn)
            try:
                yield t
                self.fault("before_commit")
                conn.execute("COMMIT")
            except BaseException as e:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                if isinstance(e, (sqlite3.Error,)):
                    raise _translate(e) from None
                raise
        for fn in t._post_commit:  # noqa: SLF001
            fn()


class SqliteStore(_SqlStoreBase):
    """Durable store at ``path``. Safe for use from multiple threads and processes."""

    def __init__(self, path: str, *, key_protector: KeyProtector, create: bool = False) -> None:
        if key_protector is None:
            raise E2EEError(Category.INVALID_ARGUMENT, "a KeyProtector must be selected explicitly")
        self.path = os.fspath(path)
        self.key_protector = key_protector
        if not os.path.exists(self.path):
            if not create:
                raise E2EEError(Category.NOT_INITIALIZED, "store does not exist")
            try:
                fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
                os.close(fd)
            except FileExistsError:
                pass
            except OSError:
                raise StorageError("cannot create store file") from None
        self._check_permissions()
        self._local = threading.local()
        try:
            self._init_schema(self._connection())
        except sqlite3.Error as e:
            raise _translate(e) from None

    def _check_permissions(self) -> None:
        if os.name != "posix":
            return
        for f in (self.path, self.path + "-wal", self.path + "-shm"):
            try:
                st = os.stat(f)
            except FileNotFoundError:
                continue
            except OSError:
                raise StorageError("cannot stat store file") from None
            if stat.S_IMODE(st.st_mode) & 0o077:
                raise E2EEError(Category.INVALID_ARGUMENT,
                                "store file is accessible to group/others; restrict it to mode 0600")

    def _connection(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None or getattr(self._local, "pid", None) != os.getpid():
            c = sqlite3.connect(self.path, isolation_level=None, timeout=_BUSY_TIMEOUT_MS / 1000)
            c.execute(f"PRAGMA busy_timeout={_BUSY_TIMEOUT_MS}")
            c.execute("PRAGMA secure_delete=ON")
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=FULL")
            self._local.conn = c
            self._local.pid = os.getpid()
        return c

    def scrub_after_key_deletion(self) -> None:
        try:
            self._connection().execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        except sqlite3.Error:
            pass  # best effort; a later checkpoint overwrites the frames

    def close(self) -> None:
        """Close this thread's connection (other threads' connections close on GC)."""
        c = getattr(self._local, "conn", None)
        if c is not None:
            c.close()
            self._local.conn = None

    def connect_application(self) -> sqlite3.Connection:
        """A new connection to the same database for application tables (autocommit mode)."""
        c = sqlite3.connect(self.path, isolation_level=None, timeout=_BUSY_TIMEOUT_MS / 1000)
        c.execute(f"PRAGMA busy_timeout={_BUSY_TIMEOUT_MS}")
        c.execute("PRAGMA secure_delete=ON")
        c.execute("PRAGMA synchronous=FULL")
        return c

    def __repr__(self) -> str:
        return f"SqliteStore({self.path!r}, key_protector={self.key_protector.name})"


class InMemoryTestStore(_SqlStoreBase):
    """TEST-ONLY in-memory store (same schema and transaction semantics, serialised)."""

    def __init__(self, *, key_protector: KeyProtector | None = None) -> None:
        self.key_protector = key_protector or InsecurePlaintextKeys()
        self._conn = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
        self._conn.execute("PRAGMA secure_delete=ON")
        self._rlock = threading.RLock()
        self._init_schema(self._conn)

    def _connection(self) -> sqlite3.Connection:
        return self._conn

    def close(self) -> None:
        self._conn.close()

    @contextlib.contextmanager
    def _lock(self) -> Iterator[None]:
        with self._rlock:
            yield

    def __repr__(self) -> str:
        return "InMemoryTestStore(TEST-ONLY)"
