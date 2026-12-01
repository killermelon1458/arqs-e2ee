"""High-level E2EE engine: identity, offline pairing, seal/open, transactional acceptance.

Thread-safety: an ``E2EE`` instance may be shared between threads. Every state change
runs in one store transaction (``BEGIN IMMEDIATE`` on SQLite), which serialises pairing,
revocation and acceptance (compare-and-set against committed state). Methods block on
storage I/O and on the SQLite busy timeout; a busy store surfaces as STORAGE_FAILURE
(outcome TRANSIENT).
"""
from __future__ import annotations

import dataclasses
import hmac
import sqlite3
from typing import Callable, Iterable

from . import crypto, wire
from .clock import Clock, SystemClock
from .errors import Category, E2EEError, Outcome, outcome_for
from .limits import I63_MAX, Limits
from .store import Txn, _SqlStoreBase
from .text import decode_artifact, encode_artifact

PENDING, CONSUMED, CANCELLED, EXPIRED = "PENDING", "CONSUMED", "CANCELLED", "EXPIRED"
RESPONDED, REVOKED, ACTIVE = "RESPONDED", "REVOKED", "ACTIVE"

_MINT = object()  # module-private capability for constructing VerifiedMessage

# Key-check value (PY-F38 / PYR-F8): a constant wrapped by the store's KeyProtector under its
# own AEAD label, stored in ``meta``. If it fails to unwrap, the configured wrapping key is
# wrong/unavailable (KEY_UNAVAILABLE, transient); if it unwraps but an identity key does not,
# the stored key record was tampered with or corrupted (STATE_CORRUPT).
_KEY_CHECK_LABEL = b"arqs-e2ee/key-check/v1"
_KEY_CHECK_PLAIN = b"arqs-e2ee key-check value v1\x00\x00\x00\x00"
_INBOX_SAVEPOINT = "arqs_e2ee_inbox"


# --- value types -----------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class PublicIdentity:
    identity_id: bytes
    x25519_public: bytes
    ed25519_public: bytes
    context: str

    def as_json(self) -> dict:
        return {
            "identity_id": self.identity_id.hex(),
            "x25519_public": self.x25519_public.hex(),
            "ed25519_public": self.ed25519_public.hex(),
            "context": self.context,
        }


@dataclasses.dataclass(frozen=True)
class InspectResult:
    kind: str  # "invitation" | "response"
    identity_id: bytes
    invitation_id: bytes
    context: str
    artifact_hash: bytes
    invitation_hash: bytes | None = None  # responses only


@dataclasses.dataclass(frozen=True)
class PairingResult:
    relationship_id: bytes
    peer_identity_id: bytes
    replaced_relationship_id: bytes | None = None


@dataclasses.dataclass(frozen=True)
class PeerInfo:
    relationship_id: bytes
    peer_identity_id: bytes
    state: str
    role: str
    context: str
    profile: str


@dataclasses.dataclass(frozen=True)
class InvitationInfo:
    invitation_id: bytes
    state: str
    reason: str | None
    created_ms: int
    expires_ms: int
    relationship_id: bytes | None


@dataclasses.dataclass(frozen=True)
class SealedMessage:
    message_id: bytes
    envelope: bytes
    signed_message: bytes

    def __repr__(self) -> str:
        return f"SealedMessage(message_id={self.message_id.hex()}, envelope=<{len(self.envelope)} bytes>)"


class VerifiedMessage:
    """Immutable authenticated message. Only ``E2EE.open`` can construct one."""

    __slots__ = (
        "local_identity_id", "relationship_id", "sender_identity_id", "recipient_identity_id",
        "message_id", "context", "profile", "content_digest", "_payload", "_signed",
    )

    def __init__(self, mint: object, *, local_identity_id: bytes, relationship_id: bytes, sender_identity_id: bytes,
                 recipient_identity_id: bytes, message_id: bytes, context: str, content_digest: bytes,
                 payload: bytes, signed: bytes) -> None:
        if mint is not _MINT:
            raise TypeError("VerifiedMessage can only be produced by E2EE.open")
        s = object.__setattr__
        s(self, "local_identity_id", local_identity_id)
        s(self, "relationship_id", relationship_id)
        s(self, "sender_identity_id", sender_identity_id)
        s(self, "recipient_identity_id", recipient_identity_id)
        s(self, "message_id", message_id)
        s(self, "context", context)
        s(self, "profile", wire.PROFILE)
        s(self, "content_digest", content_digest)
        s(self, "_payload", payload)
        s(self, "_signed", signed)

    def __setattr__(self, k, v):  # noqa: ANN001
        raise AttributeError("VerifiedMessage is immutable")

    def __delattr__(self, k):  # noqa: ANN001
        raise AttributeError("VerifiedMessage is immutable")

    def __reduce__(self):
        raise TypeError("VerifiedMessage is not serialisable")

    @property
    def payload(self) -> bytes:
        return self._payload  # bytes are immutable; no copy needed

    @property
    def signed_message(self) -> bytes:
        return self._signed

    @property
    def replay_key(self) -> tuple[bytes, bytes, bytes, bytes]:
        return (self.local_identity_id, self.relationship_id, self.sender_identity_id, self.message_id)

    def __repr__(self) -> str:  # no payload in repr
        return (f"VerifiedMessage(relationship_id={self.relationship_id.hex()}, "
                f"message_id={self.message_id.hex()}, payload=<{len(self._payload)} bytes>)")


@dataclasses.dataclass(frozen=True)
class OpenResult:
    """Result of ``open``. ``verified`` is set iff authentication succeeded.

    ``outcome`` is None for a verified message (not yet accepted), otherwise one of
    PERMANENT_REJECT, PAIRING_DEFERRED, TRANSIENT, IDENTITY_UNAVAILABLE.
    """

    verified: VerifiedMessage | None
    outcome: Outcome | None
    category: Category | None
    eligible_invitation_ids: frozenset = frozenset()

    def __repr__(self) -> str:
        return f"OpenResult(outcome={self.outcome}, category={self.category}, verified={self.verified!r})"


@dataclasses.dataclass(frozen=True)
class AcceptResult:
    outcome: Outcome
    category: Category | None = None


@dataclasses.dataclass(frozen=True)
class DeferralResult:
    outcome: Outcome  # PAIRING_DEFERRED (custody recorded) or PERMANENT_REJECT / TRANSIENT
    category: Category | None
    newly_stored: bool = False


@dataclasses.dataclass(frozen=True)
class ReprocessItem:
    digest: bytes
    envelope: bytes
    result: OpenResult


class _Deferred(Exception):
    """Internal: carries a committed-state error out of a transaction body."""

    def __init__(self, err: E2EEError) -> None:
        self.err = err


def _now_checked(clock: Clock) -> int:
    v = clock.now_ms()
    if not isinstance(v, int) or isinstance(v, bool) or v < 0 or v > I63_MAX:
        raise E2EEError(Category.CLOCK_UNRELIABLE, "clock returned an invalid value")
    return v


def _check_id(v: object, n: int, what: str) -> bytes:
    if not isinstance(v, bytes) or len(v) != n:
        raise E2EEError(Category.INVALID_ARGUMENT, f"{what} must be {n} bytes")
    return v


# --- engine ------------------------------------------------------------------------------

class E2EE:
    """One local identity bound to one security store and one immutable context."""

    def __init__(self, _mint: object, store: _SqlStoreBase, clock: Clock, limits: Limits, row: tuple,
                 key_check: bytes | None = None) -> None:
        if _mint is not _MINT:
            raise TypeError("use E2EE.initialize() or E2EE.load()")
        self._store = store
        self._clock = clock
        self._limits = limits
        self._set_identity(row, key_check)

    # ---- identity lifecycle ----------------------------------------------------------
    @staticmethod
    def _verify_key_check(kp, blob: bytes) -> None:  # noqa: ANN001
        """Distinguish a wrong/unavailable wrapping key (transient) from a corrupted key record."""
        try:
            v = kp.unprotect(blob, _KEY_CHECK_LABEL)
        except E2EEError as e:
            if e.category == Category.KEY_UNAVAILABLE:
                raise
            raise E2EEError(Category.KEY_UNAVAILABLE, "wrapping key does not match this store") from None
        except Exception:  # noqa: BLE001
            raise E2EEError(Category.KEY_UNAVAILABLE, "key protector failed") from None
        if not isinstance(v, (bytes, bytearray)) or not hmac.compare_digest(bytes(v), _KEY_CHECK_PLAIN):
            raise E2EEError(Category.KEY_UNAVAILABLE, "wrapping key does not match this store")

    @staticmethod
    def _key_check_blob(store: _SqlStoreBase) -> bytes:
        return store.key_protector.protect(_KEY_CHECK_PLAIN, _KEY_CHECK_LABEL)

    def _set_identity(self, row: tuple, key_check: bytes | None = None) -> None:
        lid, xpub, epub, xpriv, eseed, ctx = row
        kp = self._store.key_protector
        if key_check is not None:
            self._verify_key_check(kp, key_check)
        try:
            x_raw = kp.unprotect(xpriv, b"arqs-e2ee/x25519/" + lid)
            e_raw = kp.unprotect(eseed, b"arqs-e2ee/ed25519/" + lid)
        except E2EEError:
            raise
        except Exception:  # noqa: BLE001
            raise E2EEError(Category.KEY_UNAVAILABLE, "key protector failed") from None
        kem = crypto.KemPrivateKey(x_raw)
        sig = crypto.SigningKey(e_raw)
        ident = wire.Identity(kem.public, sig.public)
        if kem.public != xpub or sig.public != epub or ident.identity_id != lid:
            raise E2EEError(Category.STATE_CORRUPT, "stored identity is inconsistent")
        wire.validate_context(ctx)
        self._kem, self._sig, self._ident, self._lid, self._ctx = kem, sig, ident, lid, ctx

    @classmethod
    def initialize(cls, store: _SqlStoreBase, context: str, *, clock: Clock | None = None,
                   limits: Limits | None = None) -> "E2EE":
        """First initialisation: generate and atomically persist a new identity."""
        wire.validate_context(context)
        clock = clock or SystemClock()
        limits = limits or Limits()
        row = cls._new_identity_row(store, context)
        kc = cls._key_check_blob(store)
        with store.transaction() as t:
            now = _now_checked(clock)  # sampled while the write lock is held (PYR-F1)
            if t.one("SELECT 1 FROM identity") is not None:
                raise E2EEError(Category.IDENTITY_EXISTS, "store already holds an identity")
            if cls._other_security_state(t):
                raise E2EEError(Category.STATE_CORRUPT, "security state present without identity")
            t.x("INSERT OR REPLACE INTO meta VALUES ('key_check', ?)", (kc,))
            cls._insert_identity(t, row, now)
        return cls(_MINT, store, clock, limits, row[:6])

    @staticmethod
    def _new_identity_row(store: _SqlStoreBase, context: str) -> tuple:
        kem = crypto.KemPrivateKey.generate()
        sig = crypto.SigningKey.generate()
        lid = wire.Identity(kem.public, sig.public).identity_id
        kp = store.key_protector
        return (lid, kem.public, sig.public, kp.protect(kem.raw_bytes(), b"arqs-e2ee/x25519/" + lid),
                kp.protect(sig.seed_bytes(), b"arqs-e2ee/ed25519/" + lid), context)

    @staticmethod
    def _insert_identity(t: Txn, row: tuple, now: int) -> None:
        t.x("INSERT INTO identity VALUES (1,?,?,?,?,?,?,?)", row + (now,))
        t.x("INSERT INTO clock_state VALUES (?,?,1,0)", (row[0], now))

    @staticmethod
    def _other_security_state(t: Txn) -> bool:
        return any(t.one(f"SELECT 1 FROM {tbl} LIMIT 1") is not None
                   for tbl in ("retired_identity", "relationship", "invitation", "responder", "replay",
                               "clock_state", "deferred"))

    @classmethod
    def load(cls, store: _SqlStoreBase, *, clock: Clock | None = None, limits: Limits | None = None) -> "E2EE":
        """Load the existing identity. Never generates keys."""
        with store.transaction(write=False) as t:
            row = t.one("SELECT identity_id,x25519_public,ed25519_public,x25519_private,ed25519_seed,context FROM identity")
            if row is None:
                if cls._other_security_state(t):
                    raise E2EEError(Category.STATE_CORRUPT, "security state present without identity")
                raise E2EEError(Category.NOT_INITIALIZED, "no identity in store")
            kc = t.one("SELECT v FROM meta WHERE k='key_check'")
        # Stores created before the key-check value existed have none; they keep the old
        # behaviour (any unwrap failure is STATE_CORRUPT) until the next reset_identity.
        return cls(_MINT, store, clock or SystemClock(), limits or Limits(), tuple(row),
                   bytes(kc[0]) if kc is not None else None)

    def reset_identity(self) -> tuple[PublicIdentity, list[bytes]]:
        """Explicit reset: retire old keys, disable all old trust/pairing state, enable a new identity.

        Returns the new public identity and the relationship IDs that were revoked so the
        application can reconcile transport cleanup.
        """
        row = self._new_identity_row(self._store, self._ctx)
        kc = self._key_check_blob(self._store)
        with self._store.transaction() as t:
            self._require_current(t)
            now = _now_checked(self._clock)
            old = self._lid
            revoked = [r[0] for r in t.q("SELECT relationship_id FROM relationship WHERE lid=? AND state='ACTIVE'", (old,))]
            t.x("UPDATE relationship SET state='REVOKED', reason='identity-reset' WHERE lid=? AND state='ACTIVE'", (old,))
            t.x("UPDATE responder SET state='REVOKED' WHERE lid=? AND state='RESPONDED'", (old,))
            t.x("UPDATE invitation SET state='CANCELLED', reason='identity-reset' WHERE lid=? AND state='PENDING'", (old,))
            t.x("DELETE FROM deferred WHERE lid=?", (old,))
            t.x("INSERT INTO retired_identity VALUES (?,?,?)", (old, self._ctx, now))
            t.x("DELETE FROM identity")
            t.x("INSERT OR IGNORE INTO meta VALUES ('key_check', ?)", (kc,))
            self._insert_identity(t, row, now)
        # PYR-F6: the deleted identity row (old private keys) is zeroed in the database pages
        # (secure_delete=ON); truncate the WAL so no older page image survives in -wal.
        self._store.scrub_after_key_deletion()
        self._set_identity(row[:6])
        return self.public_identity(), revoked

    def public_identity(self) -> PublicIdentity:
        return PublicIdentity(self._lid, self._ident.x25519_public, self._ident.ed25519_public, self._ctx)

    @property
    def identity_id(self) -> bytes:
        return self._lid

    @property
    def context(self) -> str:
        return self._ctx

    @property
    def limits(self) -> Limits:
        return self._limits

    def __repr__(self) -> str:
        return f"E2EE(identity_id={self._lid.hex()}, context={self._ctx!r})"

    def _require_current(self, t: Txn) -> None:
        row = t.one("SELECT identity_id FROM identity")
        if row is None or row[0] != self._lid:
            raise E2EEError(Category.IDENTITY_UNAVAILABLE, "local identity no longer current")

    # ---- clock / expiry ------------------------------------------------------------------
    def _is_expired(self, row: tuple, now: int, mono: tuple[str, int] | None) -> bool:
        expires_ms, lifetime_ms, dom, created_ns = row
        if now >= expires_ms:
            return True
        if mono is not None and dom is not None and created_ns is not None and mono[0] == dom:
            if mono[1] - created_ns >= lifetime_ms * 1_000_000:
                return True
        return False

    def _sweep_expired(self, t: Txn, now: int, mono: tuple[str, int] | None) -> None:
        for inv_id, e, lt, dom, ns in t.q(
            "SELECT invitation_id,expires_ms,lifetime_ms,mono_domain,mono_created_ns FROM invitation "
            "WHERE lid=? AND state='PENDING'", (self._lid,)
        ):
            if self._is_expired((e, lt, dom, ns), now, mono):
                t.x("UPDATE invitation SET state='EXPIRED', reason='expired' WHERE lid=? AND invitation_id=?",
                    (self._lid, inv_id))

    def _now_locked(self, t: Txn) -> tuple[int, tuple[str, int] | None]:
        """Sample wall and monotonic time. MUST be called inside a write transaction, after the
        write lock is held (PYR-F1): concurrent operations then observe time in commit order,
        so a legitimate concurrent operation can never look like a clock rollback and a stale
        sample can never be used after another transaction's state change.
        """
        del t  # the parameter documents (and forces call sites to show) the lock requirement
        return _now_checked(self._clock), self._clock.monotonic()

    def _clock_gate(self, t: Txn, now: int, mono: tuple[str, int] | None, *,
                    advance: bool = True) -> E2EEError | None:
        """Evaluate the wall clock against the persistent high-water mark.

        ``now`` must come from ``_now_locked`` in this transaction. ``advance=False`` (the
        receive path: unauthenticated input, R5) only compares against the mark and never
        moves it forward, so a briefly-ahead clock plus an unknown-relationship envelope
        cannot ratchet the mark into the future; invitation operations advance it.

        On rollback: retire every pending invitation (EXPIRED only if monotonic evidence
        independently proves expiry, otherwise CANCELLED/clock-rollback; Rev 4 §6.1, PY-F06b:
        the high-water mark itself may be the bogus time), expire deferrals, and mark the clock
        unreliable until ``acknowledge_clock_correction``. Returns the error to raise
        after commit, or None (mark advanced).
        """
        row = t.one("SELECT high_water_ms, unreliable FROM clock_state WHERE lid=?", (self._lid,))
        if row is None:
            raise E2EEError(Category.STATE_CORRUPT, "clock state missing")
        hw, unreliable = row
        if unreliable:
            return E2EEError(Category.CLOCK_UNRELIABLE, "clock rollback detected; acknowledgment required")
        if now < hw:
            self._retire_pending_for_clock_failure(t, mono, "clock-rollback")
            self._expire_deferrals_for_clock_failure(t)
            t.x("UPDATE clock_state SET unreliable=1 WHERE lid=?", (self._lid,))
            return E2EEError(Category.CLOCK_UNRELIABLE, "clock rollback detected")
        if advance and now > hw:
            t.x("UPDATE clock_state SET high_water_ms=? WHERE lid=?", (now, self._lid))
        return None

    def _retire_pending_for_clock_failure(self, t: Txn, mono: tuple[str, int] | None, reason: str) -> int:
        """Retire every PENDING invitation after clock failure (section 6.1, PY-F06b).

        The wall clock (and the high-water mark derived from it) is the unreliable input, so
        only monotonic evidence from the same time domain may record EXPIRED; everything else
        becomes CANCELLED with the clock-failure ``reason``. Returns the number retired.
        """
        n = 0
        for inv_id, lt, dom, ns in t.q(
            "SELECT invitation_id,lifetime_ms,mono_domain,mono_created_ns FROM invitation "
            "WHERE lid=? AND state='PENDING'", (self._lid,)
        ):
            proven = (mono is not None and dom is not None and ns is not None and mono[0] == dom
                      and mono[1] - ns >= lt * 1_000_000)
            t.x("UPDATE invitation SET state=?, reason=? WHERE lid=? AND invitation_id=?",
                (EXPIRED, "expired", self._lid, inv_id) if proven else (CANCELLED, reason, self._lid, inv_id))
            n += 1
        return n

    def report_clock_unreliable(self) -> None:
        """Application signal that local time is known unreliable (section 6.1)."""
        with self._store.transaction() as t:
            self._require_current(t)
            self._retire_pending_for_clock_failure(t, self._clock.monotonic(), "clock-unreliable")
            self._expire_deferrals_for_clock_failure(t)
            t.x("UPDATE clock_state SET unreliable=1 WHERE lid=?", (self._lid,))

    def acknowledge_clock_correction(self) -> int:
        """Explicit local acknowledgment of a corrected clock: start a new high-water epoch.

        If a clock failure was detected or reported (and not yet acknowledged), or the wall clock is
        still below the high-water mark, every PENDING invitation is retired first: EXPIRED only with
        monotonic evidence, otherwise CANCELLED/clock-epoch (section 6.1, as Kotlin; PR4-04). Without
        a clock failure nothing is retired. Returns the number of invitations retired by this call.
        """
        with self._store.transaction() as t:
            self._require_current(t)
            now, mono = self._now_locked(t)
            hw, unreliable = t.one("SELECT high_water_ms, unreliable FROM clock_state WHERE lid=?", (self._lid,))
            n = self._retire_pending_for_clock_failure(t, mono, "clock-epoch") if (unreliable or now < hw) else 0
            t.x("UPDATE clock_state SET high_water_ms=?, epoch=epoch+1, unreliable=0 WHERE lid=?", (now, self._lid))
        return n

    # ---- pairing: initiator ------------------------------------------------------------
    def create_invitation(self, lifetime_ms: int | None = None) -> str:
        lifetime = self._limits.invitation_lifetime_ms if lifetime_ms is None else lifetime_ms
        if not isinstance(lifetime, int) or isinstance(lifetime, bool) or lifetime <= 0 or lifetime > I63_MAX:
            raise E2EEError(Category.INVALID_ARGUMENT, "lifetime must be a finite positive duration")
        with self._tx_deferred_errors() as t:
            self._require_current(t)
            now, mono = self._now_locked(t)
            if now + lifetime > I63_MAX:
                raise E2EEError(Category.INVALID_ARGUMENT, "expiry overflow")  # rolls back
            err = self._clock_gate(t, now, mono)
            if err:
                raise _Deferred(err)
            self._sweep_expired(t, now, mono)
            (n,) = t.one("SELECT COUNT(*) FROM invitation WHERE lid=? AND state='PENDING'", (self._lid,))
            if n >= self._limits.max_pending_invitations:
                raise _Deferred(E2EEError(Category.LIMIT_EXCEEDED, "too many pending invitations"))
            while True:
                inv_id = crypto.random_bytes(32)
                if t.one("SELECT 1 FROM invitation WHERE lid=? AND invitation_id=?", (self._lid, inv_id)) is None:
                    break
            signed = wire.sign1(wire.invitation_payload(inv_id, self._ctx, self._ident), self._sig)
            (epoch,) = t.one("SELECT epoch FROM clock_state WHERE lid=?", (self._lid,))
            t.x("INSERT INTO invitation (lid,invitation_id,signed,context,created_ms,expires_ms,lifetime_ms,"
                "mono_domain,mono_created_ns,epoch,state) VALUES (?,?,?,?,?,?,?,?,?,?,'PENDING')",
                (self._lid, inv_id, signed, self._ctx, now, now + lifetime, lifetime,
                 mono[0] if mono else None, mono[1] if mono else None, epoch))
            self._store.fault("create_invitation")
        return encode_artifact(signed)

    def cancel_invitation(self, invitation_id: bytes) -> str:
        _check_id(invitation_id, 32, "invitation_id")
        with self._tx_deferred_errors() as t:
            self._require_current(t)
            now, mono = self._now_locked(t)
            self._sweep_expired(t, now, mono)
            row = t.one("SELECT state FROM invitation WHERE lid=? AND invitation_id=?", (self._lid, invitation_id))
            if row is None:
                raise _Deferred(E2EEError(Category.UNKNOWN_INVITATION, "no such invitation"))
            st = row[0]
            if st == PENDING:
                t.x("UPDATE invitation SET state='CANCELLED', reason='cancelled' WHERE lid=? AND invitation_id=?",
                    (self._lid, invitation_id))
                self._gc_deferred(t)  # section 8.2 rule 3: early removal (PR4-06)
                return CANCELLED
            if st == CANCELLED:
                raise _Deferred(E2EEError(Category.PAIRING_CANCELLED, "invitation already cancelled"))
            if st == EXPIRED:
                raise _Deferred(E2EEError(Category.PAIRING_EXPIRED, "invitation expired"))
            raise _Deferred(E2EEError(Category.PAIRING_ALREADY_USED, "invitation already consumed"))

    def list_invitations(self) -> list[InvitationInfo]:
        with self._store.transaction() as t:
            self._require_current(t)
            now, mono = self._now_locked(t)
            self._sweep_expired(t, now, mono)
            rows = t.q("SELECT invitation_id,state,reason,created_ms,expires_ms,relationship_id FROM invitation "
                       "WHERE lid=? ORDER BY created_ms", (self._lid,))
        return [InvitationInfo(*r) for r in rows]

    def complete_pairing(self, text: str | bytes, approve_identity_id: bytes,
                         replace_relationship_id: bytes | None = None) -> PairingResult:
        """Initiator: explicitly approve the responder identity and consume the invitation.

        ``replace_relationship_id`` explicitly designates an ACTIVE relationship to revoke atomically
        with the new one's creation (section 6.4 "Explicit relationship replacement"). It may belong
        to a different peer identity (device replacement, reinstall); it is never inferred, failure
        leaves it ACTIVE, and no replay, deferral or trust state is transferred. On an idempotent
        retry of an already committed completion the result carries the committed relationship ID;
        ``replaced_relationship_id`` is reported only by the committing call (PR4-05).
        """
        _check_id(approve_identity_id, 32, "approve_identity_id")
        if replace_relationship_id is not None:
            _check_id(replace_relationship_id, 32, "replace_relationship_id")
        resp = wire.parse_pairing_artifact(decode_artifact(text))
        if not isinstance(resp, wire.Response):
            raise E2EEError(Category.INVALID_ARTIFACT, "artifact is not a response")
        if resp.context != self._ctx:
            raise E2EEError(Category.CONTEXT_MISMATCH, "response context differs from local context")
        peer = resp.identity
        pid = peer.identity_id
        self._check_not_self(peer)
        if approve_identity_id != pid:
            raise E2EEError(Category.APPROVAL_MISMATCH, "approval does not name the responder identity")
        with self._tx_deferred_errors() as t:
            self._require_current(t)
            now, mono = self._now_locked(t)
            row = t.one("SELECT signed,context,state,accepted_response,relationship_id,expires_ms,lifetime_ms,"
                        "mono_domain,mono_created_ns FROM invitation WHERE lid=? AND invitation_id=?",
                        (self._lid, resp.invitation_id))
            if row is None:
                raise E2EEError(Category.UNKNOWN_INVITATION, "no matching invitation")
            signed_inv, ictx, st, accepted, rel_id, exp, lt, dom, ns = row
            if crypto.sha256(signed_inv) != resp.invitation_hash:
                raise E2EEError(Category.PAIRING_CONFLICT, "response binds to a different invitation")
            if ictx != resp.context:
                raise E2EEError(Category.CONTEXT_MISMATCH, "response context differs from invitation")
            if st == CONSUMED:
                rel = t.one("SELECT state, peer_identity_id FROM relationship WHERE lid=? AND relationship_id=?",
                            (self._lid, rel_id))
                if accepted == resp.signed_bytes and rel is not None and rel[0] == ACTIVE:
                    return PairingResult(rel_id, rel[1])
                raise E2EEError(Category.PAIRING_ALREADY_USED, "invitation already consumed")
            if st == CANCELLED:
                raise E2EEError(Category.PAIRING_CANCELLED, "invitation cancelled")
            if st == EXPIRED:
                raise E2EEError(Category.PAIRING_EXPIRED, "invitation expired")
            err = self._clock_gate(t, now, mono)
            if err:
                raise _Deferred(err)
            if self._is_expired((exp, lt, dom, ns), now, mono):
                t.x("UPDATE invitation SET state='EXPIRED', reason='expired' WHERE lid=? AND invitation_id=?",
                    (self._lid, resp.invitation_id))
                raise _Deferred(E2EEError(Category.PAIRING_EXPIRED, "invitation expired"))
            self._check_key_reuse(t, peer)
            replaced = self._resolve_replacement(t, pid, replace_relationship_id)
            self._check_relationship_quota(t, replaced)
            new_rel = wire.relationship_id(signed_inv, resp.signed_bytes)
            if replaced is not None:
                self._revoke_in_txn(t, replaced, "replaced")
            t.x("INSERT INTO relationship VALUES (?,?,?,?,?,?,?,'initiator','ACTIVE',?,NULL)",
                (self._lid, new_rel, pid, peer.x25519_public, peer.ed25519_public, self._ctx, wire.PROFILE, now))
            t.x("UPDATE invitation SET state='CONSUMED', accepted_response=?, relationship_id=? "
                "WHERE lid=? AND invitation_id=?", (resp.signed_bytes, new_rel, self._lid, resp.invitation_id))
            self._store.fault("complete_pairing")
        return PairingResult(new_rel, pid, replaced)

    # ---- pairing: responder ------------------------------------------------------------
    def accept_invitation(self, text: str | bytes, approve_identity_id: bytes,
                          replace_relationship_id: bytes | None = None) -> str:
        """Responder: explicitly approve the initiator identity; returns response text.

        ``replace_relationship_id`` has the same explicit-replacement semantics as in
        ``complete_pairing``; the designated relationship is revoked in the accepting transaction.
        """
        _check_id(approve_identity_id, 32, "approve_identity_id")
        if replace_relationship_id is not None:
            _check_id(replace_relationship_id, 32, "replace_relationship_id")
        inv = wire.parse_pairing_artifact(decode_artifact(text))
        if not isinstance(inv, wire.Invitation):
            raise E2EEError(Category.INVALID_ARTIFACT, "artifact is not an invitation")
        if inv.context != self._ctx:
            raise E2EEError(Category.CONTEXT_MISMATCH, "invitation context differs from local context")
        peer = inv.identity
        pid = peer.identity_id
        self._check_not_self(peer)
        if approve_identity_id != pid:
            raise E2EEError(Category.APPROVAL_MISMATCH, "approval does not name the initiator identity")
        inv_hash = inv.invitation_hash
        with self._store.transaction() as t:
            self._require_current(t)
            now, _mono = self._now_locked(t)
            rec = t.one("SELECT state, response, relationship_id FROM responder WHERE lid=? AND invitation_hash=?",
                        (self._lid, inv_hash))
            if rec is not None:
                st, response, rel_id = rec
                rel = t.one("SELECT state FROM relationship WHERE lid=? AND relationship_id=?", (self._lid, rel_id))
                if st == RESPONDED and rel is not None and rel[0] == ACTIVE:
                    return encode_artifact(response)
                raise E2EEError(Category.PAIRING_ALREADY_USED, "invitation already answered and revoked")
            if t.one("SELECT 1 FROM responder WHERE lid=? AND initiator_identity_id=? AND context=? AND invitation_id=?",
                     (self._lid, pid, inv.context, inv.invitation_id)) is not None:
                raise E2EEError(Category.PAIRING_CONFLICT, "different invitation with the same identifiers")
            self._check_key_reuse(t, peer)
            replaced = self._resolve_replacement(t, pid, replace_relationship_id)
            self._check_relationship_quota(t, replaced)
            response = wire.sign1(wire.response_payload(inv.invitation_id, inv_hash, self._ctx, self._ident), self._sig)
            new_rel = wire.relationship_id(inv.signed_bytes, response)
            if replaced is not None:
                self._revoke_in_txn(t, replaced, "replaced")
            t.x("INSERT INTO relationship VALUES (?,?,?,?,?,?,?,'responder','ACTIVE',?,NULL)",
                (self._lid, new_rel, pid, peer.x25519_public, peer.ed25519_public, self._ctx, wire.PROFILE, now))
            t.x("INSERT INTO responder VALUES (?,?,?,?,?,?,?,?,'RESPONDED')",
                (self._lid, inv_hash, pid, inv.context, inv.invitation_id, inv.signed_bytes, response, new_rel))
            self._store.fault("accept_invitation")
        return encode_artifact(response)

    # ---- pairing helpers ----------------------------------------------------------------
    def inspect_artifact(self, text: str | bytes) -> InspectResult:
        """Read-only strict parse, key checks, context equality and self-signature check."""
        obj = wire.parse_pairing_artifact(decode_artifact(text))
        if obj.context != self._ctx:
            raise E2EEError(Category.CONTEXT_MISMATCH, "artifact context differs from local context")
        if isinstance(obj, wire.Invitation):
            return InspectResult("invitation", obj.identity.identity_id, obj.invitation_id, obj.context,
                                 obj.invitation_hash)
        return InspectResult("response", obj.identity.identity_id, obj.invitation_id, obj.context,
                             obj.response_hash, obj.invitation_hash)

    def _check_not_self(self, peer: wire.Identity) -> None:
        if (peer.identity_id == self._lid or peer.x25519_public == self._ident.x25519_public
                or peer.ed25519_public == self._ident.ed25519_public
                or peer.x25519_public == self._ident.ed25519_public
                or peer.ed25519_public == self._ident.x25519_public):
            raise E2EEError(Category.PAIRING_CONFLICT, "self-pairing or reuse of a local public key")

    def _check_key_reuse(self, t: Txn, peer: wire.Identity) -> None:
        """Cross-peer key reuse (section 6.4, Rev 4 / KR-R8).

        A key is reused when its 32 bytes equal either public key of another known peer
        identity (ACTIVE or REVOKED relationship of this local identity). A known peer's
        signing key was proven by self-signature, so matching it is rejected regardless of
        relationship state. A known peer's encryption key was never proven, so matching it is
        rejected only while that peer has an ACTIVE relationship: a revoked peer that embedded
        someone else's encryption key cannot block that key's owner from pairing later.
        """
        pid = peer.identity_id
        keys = (peer.x25519_public, peer.ed25519_public)
        row = t.one("SELECT 1 FROM relationship WHERE lid=? AND peer_identity_id<>? AND "
                    "(peer_ed25519 IN (?,?) OR (state='ACTIVE' AND peer_x25519 IN (?,?))) LIMIT 1",
                    (self._lid, pid, *keys, *keys))
        if row is not None:
            raise E2EEError(Category.PAIRING_CONFLICT, "peer key already used by a different identity")

    def _resolve_replacement(self, t: Txn, pid: bytes, replace: bytes | None) -> bytes | None:
        same = t.one("SELECT relationship_id FROM relationship WHERE lid=? AND peer_identity_id=? AND state='ACTIVE'",
                     (self._lid, pid))
        if replace is None:
            if same is not None:
                raise E2EEError(Category.PAIRING_CONFLICT, "an active relationship with this peer exists; "
                                                           "explicit replacement approval required")
            return None
        row = t.one("SELECT state FROM relationship WHERE lid=? AND relationship_id=?", (self._lid, replace))
        if row is None or row[0] != ACTIVE:
            raise E2EEError(Category.APPROVAL_MISMATCH, "relationship approved for replacement is not active")
        if same is not None and same[0] != replace:
            raise E2EEError(Category.APPROVAL_MISMATCH, "replacement approval names a different relationship")
        return replace

    def _check_relationship_quota(self, t: Txn, replaced: bytes | None) -> None:
        (n,) = t.one("SELECT COUNT(*) FROM relationship WHERE lid=? AND state='ACTIVE'", (self._lid,))
        if n - (1 if replaced else 0) >= self._limits.max_relationships:
            raise E2EEError(Category.LIMIT_EXCEEDED, "too many relationships")

    def _revoke_in_txn(self, t: Txn, rel_id: bytes, reason: str) -> None:
        t.x("UPDATE relationship SET state='REVOKED', reason=? WHERE lid=? AND relationship_id=? AND state='ACTIVE'",
            (reason, self._lid, rel_id))
        t.x("UPDATE responder SET state='REVOKED' WHERE lid=? AND relationship_id=?", (self._lid, rel_id))

    def revoke_relationship(self, relationship_id: bytes) -> str:
        """Immediate local revocation (terminal). Revoking a revoked relationship is a no-op."""
        _check_id(relationship_id, 32, "relationship_id")
        with self._store.transaction() as t:
            self._require_current(t)
            row = t.one("SELECT state FROM relationship WHERE lid=? AND relationship_id=?", (self._lid, relationship_id))
            if row is None:
                raise E2EEError(Category.UNKNOWN_PEER, "no such relationship")
            self._revoke_in_txn(t, relationship_id, "revoked")
        return REVOKED

    def disable_all_relationships(self, reason: str = "state-rollback") -> list[bytes]:
        """Disable every active relationship (e.g. after detected state loss/rollback, section 9)."""
        with self._store.transaction() as t:
            self._require_current(t)
            ids = [r[0] for r in t.q("SELECT relationship_id FROM relationship WHERE lid=? AND state='ACTIVE'",
                                     (self._lid,))]
            for rid in ids:
                self._revoke_in_txn(t, rid, reason)
        return ids

    def list_peers(self) -> list[PeerInfo]:
        with self._store.transaction(write=False) as t:
            self._require_current(t)
            rows = t.q("SELECT relationship_id,peer_identity_id,state,role,context,profile FROM relationship "
                       "WHERE lid=? ORDER BY created_ms, relationship_id", (self._lid,))
        return [PeerInfo(*r) for r in rows]

    # ---- messaging ----------------------------------------------------------------------
    def _active_relationship(self, t: Txn, rel_id: bytes) -> tuple:
        row = t.one("SELECT peer_identity_id,peer_x25519,peer_ed25519,context,profile,state FROM relationship "
                    "WHERE lid=? AND relationship_id=?", (self._lid, rel_id))
        if row is None:
            raise E2EEError(Category.UNKNOWN_PEER, "unknown relationship")
        if row[5] != ACTIVE:
            raise E2EEError(Category.PEER_REVOKED, "relationship revoked")
        return row

    def seal(self, relationship_id: bytes, payload: bytes) -> SealedMessage:
        _check_id(relationship_id, 32, "relationship_id")
        if not isinstance(payload, (bytes, bytearray, memoryview)):
            raise E2EEError(Category.INVALID_ARGUMENT, "payload must be bytes")
        payload = bytes(payload)
        if len(payload) > self._limits.max_payload:
            raise E2EEError(Category.PAYLOAD_TOO_LARGE, "payload exceeds configured maximum")
        with self._store.transaction(write=False) as t:
            self._require_current(t)
            peer_id, peer_x, _pe, ctx, profile, _st = self._active_relationship(t, relationship_id)
        if ctx != self._ctx or profile != wire.PROFILE:
            raise E2EEError(Category.CONTEXT_MISMATCH, "relationship context/profile mismatch")
        mid = crypto.random_bytes(16)
        inner = wire.message_payload(ctx, relationship_id, self._lid, peer_id, mid, payload)
        signed = wire.sign1(inner, self._sig)
        enc_ct = crypto.hpke_seal(peer_x, wire.hpke_info(peer_id), signed)
        return SealedMessage(mid, wire.encode_envelope(peer_id, enc_ct), signed)

    def reencrypt(self, relationship_id: bytes, signed_message: bytes) -> SealedMessage:
        """Re-encrypt an identical previously signed message with a fresh HPKE context."""
        _check_id(relationship_id, 32, "relationship_id")
        inner = wire.parse_signed_message(signed_message, max_payload=self._limits.max_payload,
                                          max_signed=self._limits.max_signed_message)
        with self._store.transaction(write=False) as t:
            self._require_current(t)
            peer_id, peer_x, _pe, ctx, _p, _st = self._active_relationship(t, relationship_id)
        if (inner.relationship_id != relationship_id or inner.sender_identity_id != self._lid
                or inner.recipient_identity_id != peer_id or inner.context != ctx):
            raise E2EEError(Category.INVALID_ARGUMENT, "signed message does not belong to this relationship")
        wire.verify_sign1(inner.payload_bytes, inner.signature, self._ident.ed25519_public)
        enc_ct = crypto.hpke_seal(peer_x, wire.hpke_info(peer_id), signed_message)
        return SealedMessage(inner.message_id, wire.encode_envelope(peer_id, enc_ct), signed_message)

    def _coerce_envelope(self, envelope: object) -> bytes:
        """Accept any bytes-like envelope (PYR-F3). The size bound is applied before copying.

        A non-bytes-like argument is a caller error (TypeError), never a classification of
        the input: a carrier must not ACK and drop a message because of its own type bug.
        """
        if isinstance(envelope, bytes):
            return envelope
        if isinstance(envelope, (bytearray, memoryview)):
            mv = memoryview(envelope)
            if mv.nbytes > self._limits.max_envelope:
                raise E2EEError(Category.PAYLOAD_TOO_LARGE, "envelope too large")
            return mv.tobytes()
        raise TypeError("envelope must be a bytes-like object")

    def open(self, envelope: bytes | bytearray | memoryview) -> OpenResult:
        """Section 8.1 steps 1-5. No acceptance side effects; never returns unverified plaintext.

        Raises TypeError if ``envelope`` is not bytes-like (caller error, not an outcome).
        """
        try:
            env = self._coerce_envelope(envelope)
        except E2EEError as e:
            return OpenResult(None, outcome_for(e.category), e.category)
        try:
            return self._open(env)
        except E2EEError as e:
            return OpenResult(None, outcome_for(e.category), e.category)

    def _decrypt(self, envelope: bytes) -> tuple[wire.InnerMessage, bytes]:
        """Steps that need no security state: (1)-(4) and, for the caller, the inner message."""
        lim = self._limits
        # (1) input size, exact canonical envelope, outer version/profile, local recipient
        env = wire.parse_envelope(envelope, max_envelope=lim.max_envelope)
        if env.recipient_identity_id != self._lid:
            raise E2EEError(Category.WRONG_RECIPIENT, "envelope not addressed to local identity")
        # (2) strict enc validation + HPKE decryption
        signed = crypto.hpke_open(self._kem, wire.hpke_info(self._lid), env.enc_ct)
        # (3) canonical COSE_Sign1 + typed inner message: version, profile, ID lengths, payload limit
        inner = wire.parse_signed_message(signed, max_payload=lim.max_payload, max_signed=lim.max_signed_message)
        # (4) context and recipient equality with local configuration and outer header
        if inner.context != self._ctx:
            raise E2EEError(Category.CONTEXT_MISMATCH, "inner context mismatch")
        if inner.recipient_identity_id != self._lid or inner.recipient_identity_id != env.recipient_identity_id:
            raise E2EEError(Category.WRONG_RECIPIENT, "inner recipient mismatch")
        return inner, signed

    def _open(self, envelope: bytes) -> OpenResult:
        inner, signed = self._decrypt(envelope)
        with self._store.transaction(write=False) as t:
            self._require_current(t)
            row = t.one("SELECT peer_identity_id,peer_ed25519,context,profile,state FROM relationship "
                        "WHERE lid=? AND relationship_id=?", (self._lid, inner.relationship_id))
        if row is None:
            # No relationship (ACTIVE or REVOKED tombstone) has this ID: Rev 3 pre-deferral rule.
            return self._pre_deferral(envelope, inner)
        peer_id, peer_ed, rctx, rprof, st = row
        if st != ACTIVE:
            raise E2EEError(Category.PEER_REVOKED, "relationship revoked")
        if rctx != inner.context or rprof != wire.PROFILE:
            raise E2EEError(Category.CONTEXT_MISMATCH, "relationship context/profile mismatch")
        if inner.sender_identity_id != peer_id:
            raise E2EEError(Category.SENDER_MISMATCH, "sender is not the pinned peer")
        wire.verify_sign1(inner.payload_bytes, inner.signature, peer_ed)
        v = VerifiedMessage(
            _MINT, local_identity_id=self._lid, relationship_id=inner.relationship_id,
            sender_identity_id=inner.sender_identity_id, recipient_identity_id=inner.recipient_identity_id,
            message_id=inner.message_id, context=inner.context, content_digest=crypto.sha256(inner.payload_bytes),
            payload=inner.application_payload, signed=signed,
        )
        return OpenResult(v, None, None)

    def _pre_deferral(self, envelope: bytes, inner: wire.InnerMessage) -> OpenResult:
        """Checks that need no trusted sender key, run before PAIRING_DEFERRED (Rev 3 rule).

        Already done by the caller: size/canonical envelope, version/profile/local recipient,
        strict ``enc`` + HPKE, canonical COSE_Sign1/inner message, context/recipient/profile
        equality, ID lengths and payload limit, and "no relationship (incl. tombstone) with
        the inner relationship ID". The inner sender ID is deliberately not used to reject:
        a revoked peer may re-pair. Any failure here is PERMANENT_REJECT.
        """
        if not crypto.ed25519_signature_encoding_ok(inner.signature):
            raise E2EEError(Category.INVALID_SIGNATURE, "signature encoding invalid")
        with self._tx_deferred_errors() as t:
            self._require_current(t)
            # PR4-01: the relationship lookup in _open ran in an earlier read transaction. Re-check it
            # under the write lock; if pairing completed in between, the classification is stale and
            # the known-relationship path applies (relationships are never deleted, so this recurses once).
            known = t.one("SELECT 1 FROM relationship WHERE lid=? AND relationship_id=?",
                          (self._lid, inner.relationship_id)) is not None
            if not known:
                ids, _existing = self._admission_in_txn(t, envelope, crypto.sha256(envelope))
        if known:
            return self._open(envelope)
        return OpenResult(None, Outcome.PAIRING_DEFERRED, Category.UNKNOWN_PEER, frozenset(ids))

    def _admission_in_txn(self, t: Txn, envelope: bytes, digest: bytes) -> tuple[list[bytes], bool]:
        """Eligible pending unexpired invitations and bounded deferral capacity.

        Runs inside a ``_tx_deferred_errors`` transaction, so observed expiry / clock-rollback
        effects persist. Time is sampled here, under the write lock (PYR-F1). This is the
        receive path, driven by unauthenticated input: it compares against the clock mark but
        never advances it (R5). Returns (PENDING invitation IDs, already-in-live-custody) or
        raises ``_Deferred`` (UNKNOWN_PEER: none eligible / clock unreliable; LIMIT_EXCEEDED:
        capacity or digest collision; PAIRING_EXPIRED: terminal marker for this ciphertext).
        """
        lim = self._limits
        now, mono = self._now_locked(t)
        if self._clock_gate(t, now, mono, advance=False) is not None:
            raise _Deferred(E2EEError(Category.UNKNOWN_PEER, "unknown relationship; clock unreliable"))
        self._sweep_expired(t, now, mono)
        pending = [r[0] for r in t.q("SELECT invitation_id FROM invitation WHERE lid=? AND state='PENDING'",
                                     (self._lid,))]
        if not pending:
            raise _Deferred(E2EEError(Category.UNKNOWN_PEER, "unknown relationship"))
        self._gc_deferred(t)
        ex = t.one("SELECT ciphertext, terminal, invitation_ids FROM deferred WHERE lid=? AND digest=?",
                   (self._lid, digest))
        if ex is not None:
            if ex[1]:  # terminal marker (ciphertext already removed)
                raise _Deferred(E2EEError(Category.PAIRING_EXPIRED, "deferral expired"))
            if ex[0] != envelope:
                raise _Deferred(E2EEError(Category.LIMIT_EXCEEDED, "deferral digest collision"))
            # Later invitations never extend an existing entry's eligibility (section 8.2; PR4-03).
            own = [p for p in pending if p in self._split_ids(ex[2])]
            if not own:
                raise _Deferred(E2EEError(Category.UNKNOWN_PEER, "no own pending invitation for deferred entry"))
            return own, True
        n, total = t.one("SELECT COUNT(*), COALESCE(SUM(size),0) FROM deferred WHERE lid=?", (self._lid,))
        if n + 1 > lim.deferral_max_entries or total + len(envelope) > lim.deferral_max_bytes:
            raise _Deferred(E2EEError(Category.LIMIT_EXCEEDED, "deferral capacity exhausted"))
        return pending, False

    # ---- acceptance (section 9) ----------------------------------------------------------
    def _check_verified(self, v: VerifiedMessage) -> None:
        if type(v) is not VerifiedMessage:
            raise E2EEError(Category.INVALID_ARGUMENT, "not a VerifiedMessage")
        if v.local_identity_id != self._lid:
            raise E2EEError(Category.IDENTITY_UNAVAILABLE, "verified for a different local identity")

    def _decide(self, t: Txn, v: VerifiedMessage) -> Outcome | E2EEError:
        self._require_current(t)
        row = t.one("SELECT peer_identity_id,context,profile,state FROM relationship WHERE lid=? AND relationship_id=?",
                    (self._lid, v.relationship_id))
        if row is None:
            return E2EEError(Category.UNKNOWN_PEER, "unknown relationship")
        if row[3] != ACTIVE:
            return E2EEError(Category.PEER_REVOKED, "relationship revoked")
        if row[0] != v.sender_identity_id or row[1] != v.context or row[2] != v.profile:
            return E2EEError(Category.SENDER_MISMATCH, "relationship no longer matches")
        ex = t.one("SELECT digest FROM replay WHERE lid=? AND relationship_id=? AND sender_identity_id=? AND message_id=?",
                   v.replay_key)
        if ex is not None:
            if ex[0] == v.content_digest:
                return Outcome.DUPLICATE
            t.x("INSERT INTO replay_conflict VALUES (?,?,1) ON CONFLICT(lid,relationship_id) DO UPDATE SET count=count+1",
                (self._lid, v.relationship_id))
            return E2EEError(Category.MESSAGE_ID_CONFLICT, "message ID reused with different content")
        return Outcome.ACCEPTED

    def accept_verified(self, verified: VerifiedMessage,
                        write_inbox: Callable[[sqlite3.Connection, VerifiedMessage], None] | None = None) -> AcceptResult:
        """Transactional acceptance (section 9). Authorization is rechecked inside the transaction.

        For a NEW message the replay record is inserted first, then ``write_inbox(conn, verified)``
        runs on the store's connection, inside the same transaction and inside a SAVEPOINT.

        ``write_inbox`` contract (PYR-F4):

        * it may only read/write tables (same database file) with ordinary statements;
        * it must NOT end or alter the enclosing transaction: no ``COMMIT``/``ROLLBACK``/
          ``BEGIN``/``END``, no ``executescript()`` (which issues an implicit COMMIT), no
          ``conn.commit()``/``conn.rollback()``, and no release/rollback of the library's
          savepoint. Transaction-control statements are refused by an SQLite authorizer while
          the callback runs; it may use its own (nested) savepoints;
        * if it raises, everything (replay insertion and inbox writes) rolls back and the
          exception propagates.

        A contract violation is detected (authorizer, savepoint RELEASE, ``in_transaction``):
        the transaction rolls back and the result is TRANSIENT/STORAGE_FAILURE (the message is
        not accepted; the carrier must not ACK). Because the replay row precedes the callback,
        a transaction ended by any undetected means still commits the replay row together with
        whatever the callback wrote, so a second acceptance is a DUPLICATE (at-most-once).
        """
        self._check_verified(verified)
        for _attempt in range(3):
            try:
                with self._store.transaction() as t:
                    d = self._decide(t, verified)
                    if isinstance(d, E2EEError):
                        if d.category != Category.MESSAGE_ID_CONFLICT:
                            raise _Abort(d)
                        result = AcceptResult(d.outcome, d.category)  # commit the diagnostic counter
                    elif d is Outcome.DUPLICATE:
                        result = AcceptResult(Outcome.DUPLICATE)
                    else:
                        try:
                            t.conn.execute("INSERT INTO replay VALUES (?,?,?,?,?)",
                                           verified.replay_key + (verified.content_digest,))
                        except sqlite3.IntegrityError:
                            # lost a concurrent unique insertion: roll back everything and
                            # reclassify against the committed digest
                            raise _Retry() from None
                        if write_inbox is not None:
                            self._run_inbox_callback(t.conn, write_inbox, verified)
                        self._store.fault("after_inbox_write")
                        if not t.conn.in_transaction:
                            raise _Violation()
                        result = AcceptResult(Outcome.ACCEPTED)
                return result
            except _Retry:
                continue
            except _Violation:
                return AcceptResult(Outcome.TRANSIENT, Category.STORAGE_FAILURE)
            except _Abort as a:
                return AcceptResult(a.err.outcome, a.err.category)
            except E2EEError as e:
                return AcceptResult(e.outcome, e.category)
        return AcceptResult(Outcome.TRANSIENT, Category.STORAGE_FAILURE)

    @staticmethod
    def _run_inbox_callback(conn: sqlite3.Connection, write_inbox: Callable, verified: VerifiedMessage) -> None:
        """Run ``write_inbox`` in a savepoint with transaction control denied (PYR-F4)."""
        sp = _INBOX_SAVEPOINT
        violated: list[bool] = []

        def authorizer(action: int, arg1, arg2, _db, _trigger) -> int:  # noqa: ANN001
            if action == sqlite3.SQLITE_TRANSACTION:
                violated.append(True)
                return sqlite3.SQLITE_DENY
            if action == sqlite3.SQLITE_SAVEPOINT and isinstance(arg2, str) and arg2.lower() == sp:
                violated.append(True)
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        conn.execute(f"SAVEPOINT {sp}")
        conn.set_authorizer(authorizer)
        try:
            write_inbox(conn, verified)
        except BaseException:
            if violated:
                raise _Violation() from None
            raise
        finally:
            conn.set_authorizer(None)
        if violated or not conn.in_transaction:
            raise _Violation()
        try:
            conn.execute(f"RELEASE {sp}")
        except sqlite3.Error:
            raise _Violation() from None

    def accept_in_transaction(self, conn: sqlite3.Connection, verified: VerifiedMessage) -> AcceptResult:
        """For applications that own the transaction on their own connection to the same
        SQLite database. ``conn`` must already be inside ``BEGIN IMMEDIATE``. On ACCEPTED the
        replay record has been inserted on ``conn``; the application writes its inbox and
        commits (or rolls back) itself. Nothing is committed by this call.
        """
        self._check_verified(verified)
        if not isinstance(conn, sqlite3.Connection) or not conn.in_transaction:
            raise E2EEError(Category.INVALID_ARGUMENT, "connection must be inside an open transaction")
        t = Txn(conn)
        try:
            d = self._decide(t, verified)
            if isinstance(d, E2EEError):
                return AcceptResult(d.outcome, d.category)
            if d is Outcome.DUPLICATE:
                return AcceptResult(Outcome.DUPLICATE)
            t.x("INSERT INTO replay VALUES (?,?,?,?,?)", verified.replay_key + (verified.content_digest,))
            return AcceptResult(Outcome.ACCEPTED)
        except E2EEError as e:
            return AcceptResult(e.outcome, e.category)
        except sqlite3.IntegrityError:
            # lost a concurrent unique insertion: the application must roll back and retry
            return AcceptResult(Outcome.TRANSIENT, Category.STORAGE_FAILURE)
        except sqlite3.Error:
            return AcceptResult(Outcome.TRANSIENT, Category.STORAGE_FAILURE)

    # ---- deferral bookkeeping (section 8.2) -------------------------------------------
    @staticmethod
    def _split_ids(ids: bytes) -> set[bytes]:
        return {ids[i:i + 32] for i in range(0, len(ids), 32)}

    def _invitation_sets(self, t: Txn) -> tuple[set[bytes], set[bytes]]:
        rows = t.q("SELECT invitation_id, state FROM invitation WHERE lid=? AND state IN ('PENDING','CONSUMED')",
                   (self._lid,))
        return {r[0] for r in rows if r[1] == PENDING}, {r[0] for r in rows if r[1] == CONSUMED}

    def _expire_deferrals_for_clock_failure(self, t: Txn) -> None:
        """Clock uncertainty expires deferrals that depend on a PENDING invitation; entries tied to
        a CONSUMED invitation are awaiting reprocessing and are kept (Rev 4 section 8.2 rule 2)."""
        _pending, consumed = self._invitation_sets(t)
        for digest, ids in t.q("SELECT digest, invitation_ids FROM deferred WHERE lid=? AND terminal=0", (self._lid,)):
            if not (self._split_ids(ids) & consumed):
                self._mark_terminal(t, digest)

    def _mark_terminal(self, t: Txn, digest: bytes) -> None:
        """Turn an entry into a terminal marker: rejected ciphertext is removed and holds no byte
        quota (section 8.2 rule 5; PR4-02, as Kotlin ``asTerminalMarker``)."""
        t.x("UPDATE deferred SET terminal=1, ciphertext=NULL, size=0 WHERE lid=? AND digest=?", (self._lid, digest))

    def sweep_deferred(self) -> None:
        """Apply deadlines and invitation-state changes to deferral custody now (section 8.2 rule 3)."""
        with self._store.transaction() as t:
            self._require_current(t)
            self._gc_deferred(t)

    def _deferral_time(self, t: Txn) -> tuple[int, tuple[str, int] | None, bool]:
        """One clock sample for deferral bookkeeping (section 8.2 rule 7), inside ``t``: (wall ms,
        monotonic reading, wall clock usable). Usable means not reported unreliable, no clock failure
        awaiting acknowledgment and not below the high-water mark (section 6.1). When usable, newly
        observed invitation expiry is persisted first (as Kotlin ``deferralTime``)."""
        now, mono = self._now_locked(t)
        usable = self._clock_gate(t, now, mono, advance=False) is None
        if usable:
            self._sweep_expired(t, now, mono)
        return now, mono, usable

    @staticmethod
    def _residence_ended(first: int, deadline: int, dom: str | None, ns: int | None, now: int,
                         mono: tuple[str, int] | None, usable: bool) -> bool:
        """Section 8.2 rule 7: end of residence for a live entry. The holding period is the entry's
        own (deadline - first receipt). Same-domain monotonic evidence, or a usable wall clock at or
        after the first receipt reaching the deadline, ends it; an unusable wall clock is ignored;
        readings from another monotonic domain (a restart) are never compared; with neither kind of
        evidence the remaining lifetime is unknown and the entry ends at once (bounded recovery)."""
        period_ns = max(deadline - first, 0) * 1_000_000
        same = dom is not None and ns is not None and mono is not None and mono[0] == dom and mono[1] >= ns
        if same and mono[1] - ns >= period_ns:
            return True
        wall_ok = usable and now >= first
        if wall_ok and now >= deadline:
            return True
        return not same and not wall_ok

    def _gc_deferred(self, t: Txn) -> None:
        """Expire/drop custody entries.

        * no associated invitation PENDING or CONSUMED -> rejected, dropped (rule 3);
        * residence ended (rule 7) -> terminal marker; for entries not awaiting reprocess also on
          clock uncertainty or a wall clock below the first receipt;
        * terminal marker with no associated PENDING invitation -> dropped.
        Entries associated with a CONSUMED invitation are kept (until their residence ends) so that
        they are reprocessed from the start after pairing completion before being dropped.
        """
        now, mono, usable = self._deferral_time(t)
        pending, consumed = self._invitation_sets(t)
        for digest, ids, deadline, first, terminal, dom, ns in t.q(
            "SELECT digest, invitation_ids, deadline_ms, first_receipt_ms, terminal, mono_domain, mono_receipt_ns "
            "FROM deferred WHERE lid=?",
            (self._lid,)
        ):
            assoc = self._split_ids(ids)
            live_pending = bool(assoc & pending)
            # Entries tied to a CONSUMED invitation await reprocessing and end only when their residence
            # ends (section 8.2 rules 2 and 7); clock uncertainty alone expires only the others.
            awaiting_reprocess = bool(assoc & consumed)
            ended = self._residence_ended(first, deadline, dom, ns, now, mono, usable)
            if not terminal and (ended or (not awaiting_reprocess and (not usable or now < first))):
                terminal = 1
                self._mark_terminal(t, digest)
            if (terminal and not live_pending) or not (assoc & (pending | consumed)):
                t.x("DELETE FROM deferred WHERE lid=? AND digest=?", (self._lid, digest))

    def defer(self, envelope: bytes | bytearray | memoryview, result: OpenResult | None = None) -> DeferralResult:
        """Record custody of a PAIRING_DEFERRED envelope (bounded, persistent, deduplicated).

        The envelope is re-classified from its bytes (PYR-F2): decryption, strict parsing,
        context/recipient checks and the signature encoding checks are rerun, and then, in
        ONE write transaction, the relationship lookup, the eligible-invitation evaluation and
        the capacity check are made and the custody entry is inserted. ``result`` is only a
        hint: it is never trusted for admission. If given, a verified ``result`` is a caller
        error, and an unverified non-deferred ``result`` (e.g. capacity already exhausted at
        ``open``) is passed through unchanged with nothing stored. If the envelope's
        relationship has become ACTIVE since ``open``, nothing is stored and the outcome is
        TRANSIENT (category None): open it again.
        """
        if result is not None:
            if result.verified is not None:
                raise E2EEError(Category.INVALID_ARGUMENT, "only PAIRING_DEFERRED results can be deferred")
            if result.outcome is not Outcome.PAIRING_DEFERRED:
                return DeferralResult(result.outcome, result.category)
        lim = self._limits
        try:
            env = self._coerce_envelope(envelope)
            inner, _signed = self._decrypt(env)
            if not crypto.ed25519_signature_encoding_ok(inner.signature):
                raise E2EEError(Category.INVALID_SIGNATURE, "signature encoding invalid")
            digest = crypto.sha256(env)
            with self._tx_deferred_errors() as t:
                self._require_current(t)
                rel = t.one("SELECT state FROM relationship WHERE lid=? AND relationship_id=?",
                            (self._lid, inner.relationship_id))
                if rel is not None:
                    if rel[0] != ACTIVE:
                        return DeferralResult(Outcome.PERMANENT_REJECT, Category.PEER_REVOKED)
                    return DeferralResult(Outcome.TRANSIENT, None)  # relationship now known: reopen
                pending, existing = self._admission_in_txn(t, env, digest)
                if existing:
                    return DeferralResult(Outcome.PAIRING_DEFERRED, Category.UNKNOWN_PEER, False)
                now, mono = self._now_locked(t)
                deadline = min(now + lim.deferral_residence_ms, I63_MAX)
                t.x("INSERT INTO deferred (lid, digest, ciphertext, size, first_receipt_ms, deadline_ms, invitation_ids, "
                    "terminal, mono_domain, mono_receipt_ns) VALUES (?,?,?,?,?,?,?,0,?,?)",
                    (self._lid, digest, env, len(env), now, deadline, b"".join(sorted(pending)),
                     None if mono is None else mono[0], None if mono is None else mono[1]))
                self._store.fault("defer")
            return DeferralResult(Outcome.PAIRING_DEFERRED, Category.UNKNOWN_PEER, True)
        except E2EEError as e:
            return DeferralResult(e.outcome, e.category)

    def deferred_entries(self) -> list[tuple[bytes, bool, int]]:
        """(digest, terminal, first_receipt_ms) for every custody entry/marker (diagnostics)."""
        with self._store.transaction(write=False) as t:
            return [tuple(r) for r in t.q("SELECT digest, terminal, first_receipt_ms FROM deferred WHERE lid=? "
                                          "ORDER BY first_receipt_ms", (self._lid,))]

    def reprocess_deferred(self) -> list[ReprocessItem]:
        """Re-run ``open`` from the start on every live deferred envelope (e.g. after pairing).

        Verified results are returned for the application to ``accept_verified`` and then
        ``release_deferred``. Permanently rejected entries become terminal markers.
        """
        with self._store.transaction() as t:
            self._require_current(t)
            self._gc_deferred(t)
            live = t.q("SELECT digest, ciphertext, invitation_ids, first_receipt_ms FROM deferred "
                       "WHERE lid=? AND terminal=0 "
                       "ORDER BY first_receipt_ms",
                       (self._lid,))
        out = []
        for digest, ct, ids, first in live:
            try:
                rel_id = self._decrypt(ct)[0].relationship_id
            except E2EEError:
                rel_id = None
            for attempt in (0, 1):
                r = self.open(ct)
                if r.outcome not in (Outcome.PAIRING_DEFERRED, Outcome.PERMANENT_REJECT):
                    break  # verified, or TRANSIENT / IDENTITY_UNAVAILABLE: custody kept (rule 4, R7)
                # Decide and record in ONE write transaction against current state (PR4-01): the entry
                # must be unchanged; a relationship established since open() makes the result stale
                # (re-open once); a still-unverifiable entry stays only while one of ITS OWN
                # invitations is PENDING (rule 5).
                with self._store.transaction() as t:
                    cur = t.one("SELECT terminal, first_receipt_ms FROM deferred WHERE lid=? AND digest=?",
                                (self._lid, digest))
                    if cur is None or cur[0] or cur[1] != first:
                        decision = "skip"
                    elif attempt == 0 and rel_id is not None and t.one(
                            "SELECT 1 FROM relationship WHERE lid=? AND relationship_id=?",
                            (self._lid, rel_id)) is not None:
                        decision = "retry"
                    elif (r.outcome is Outcome.PAIRING_DEFERRED
                          and self._invitation_sets(t)[0] & self._split_ids(ids)):
                        decision = "keep"
                    else:
                        decision = "reject"
                        self._mark_terminal(t, digest)
                        self._gc_deferred(t)
                if decision == "retry":
                    continue
                if decision == "reject" and r.outcome is Outcome.PAIRING_DEFERRED:
                    r = OpenResult(None, Outcome.PERMANENT_REJECT, Category.UNKNOWN_PEER)
                break
            out.append(ReprocessItem(digest, ct, r))
        return out

    def release_deferred(self, envelope_or_digest: bytes) -> bool:
        """Drop the custody entry for an envelope after it was accepted (or explicitly discarded)."""
        d = envelope_or_digest if len(envelope_or_digest) == 32 else crypto.sha256(envelope_or_digest)
        with self._store.transaction() as t:
            return t.x("DELETE FROM deferred WHERE lid=? AND digest=? AND terminal=0", (self._lid, d)) > 0

    # ---- internals -------------------------------------------------------------------
    def _tx_deferred_errors(self):  # noqa: ANN202
        return _DeferredErrorTxn(self._store)


class _Retry(Exception):
    pass


class _Violation(Exception):
    """Internal: the write_inbox callback broke the transaction contract."""


class _Abort(Exception):
    def __init__(self, err: E2EEError) -> None:
        self.err = err


class _DeferredErrorTxn:
    """Transaction where raising ``_Deferred(err)`` COMMITS the work so far, then raises ``err``.

    Used where a rejection must persist a state change (EXPIRED at first observation,
    clock-rollback invalidation). Any other exception rolls back.
    """

    def __init__(self, store: _SqlStoreBase) -> None:
        self._store = store
        self._cm = None
        self._err: E2EEError | None = None

    def __enter__(self) -> Txn:
        self._cm = self._store.transaction()
        return self._cm.__enter__()

    def __exit__(self, et, ev, tb):  # noqa: ANN001
        if isinstance(ev, _Deferred):
            self._cm.__exit__(None, None, None)  # commit
            raise ev.err from None
        return self._cm.__exit__(et, ev, tb)


def peers_json(peers: Iterable[PeerInfo]) -> list[dict]:
    return [{"relationship_id": p.relationship_id.hex(), "peer_identity_id": p.peer_identity_id.hex(),
             "state": p.state, "role": p.role} for p in peers]
