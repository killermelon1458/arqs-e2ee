"""Structured error categories and receiver outcomes (PROTOCOL_V1.md section 8.2).

Error messages are fixed, non-sensitive strings. They never include key material,
plaintext, unverified inner fields or provider error details.
"""
from __future__ import annotations

import enum


class Category(str, enum.Enum):
    # Suggested names from IMPLEMENTATION_PLAN.md
    INVALID_ARTIFACT = "INVALID_ARTIFACT"
    UNSUPPORTED_VERSION = "UNSUPPORTED_VERSION"
    UNSUPPORTED_PROFILE = "UNSUPPORTED_PROFILE"
    PAIRING_EXPIRED = "PAIRING_EXPIRED"
    PAIRING_ALREADY_USED = "PAIRING_ALREADY_USED"
    PAIRING_CONFLICT = "PAIRING_CONFLICT"
    IDENTITY_UNAVAILABLE = "IDENTITY_UNAVAILABLE"
    UNKNOWN_PEER = "UNKNOWN_PEER"
    PEER_REVOKED = "PEER_REVOKED"
    INVALID_SIGNATURE = "INVALID_SIGNATURE"
    DECRYPTION_FAILED = "DECRYPTION_FAILED"
    WRONG_RECIPIENT = "WRONG_RECIPIENT"
    CONTEXT_MISMATCH = "CONTEXT_MISMATCH"
    MESSAGE_ID_CONFLICT = "MESSAGE_ID_CONFLICT"
    PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE"
    STORAGE_FAILURE = "STORAGE_FAILURE"
    # Additional local categories (implementation-defined, documented in README)
    INVALID_ENCODING = "INVALID_ENCODING"  # malformed/noncanonical CBOR or text outside artifacts
    INVALID_KEY = "INVALID_KEY"  # X25519/Ed25519 key or HPKE enc fails section 5.1
    SENDER_MISMATCH = "SENDER_MISMATCH"  # inner sender is not the pinned peer
    PAIRING_CANCELLED = "PAIRING_CANCELLED"
    UNKNOWN_INVITATION = "UNKNOWN_INVITATION"
    APPROVAL_MISMATCH = "APPROVAL_MISMATCH"  # explicit approval does not name this identity/state
    CLOCK_UNRELIABLE = "CLOCK_UNRELIABLE"
    LIMIT_EXCEEDED = "LIMIT_EXCEEDED"  # local policy bound (pending invitations, peers, deferral quota)
    IDENTITY_EXISTS = "IDENTITY_EXISTS"
    NOT_INITIALIZED = "NOT_INITIALIZED"
    STATE_CORRUPT = "STATE_CORRUPT"
    KEY_UNAVAILABLE = "KEY_UNAVAILABLE"
    INVALID_ARGUMENT = "INVALID_ARGUMENT"


class Outcome(str, enum.Enum):
    ACCEPTED = "ACCEPTED"
    DUPLICATE = "DUPLICATE"
    PERMANENT_REJECT = "PERMANENT_REJECT"
    PAIRING_DEFERRED = "PAIRING_DEFERRED"
    TRANSIENT = "TRANSIENT"
    IDENTITY_UNAVAILABLE = "IDENTITY_UNAVAILABLE"


_TRANSIENT = {Category.STORAGE_FAILURE, Category.KEY_UNAVAILABLE}
_TERMINAL_IDENTITY = {Category.IDENTITY_UNAVAILABLE, Category.STATE_CORRUPT, Category.NOT_INITIALIZED}


def outcome_for(category: Category) -> Outcome:
    if category in _TRANSIENT:
        return Outcome.TRANSIENT
    if category in _TERMINAL_IDENTITY:
        return Outcome.IDENTITY_UNAVAILABLE
    return Outcome.PERMANENT_REJECT


class E2EEError(Exception):
    """Base error. ``category`` is structured; ``str()`` is a fixed safe description."""

    def __init__(self, category: Category, detail: str = "") -> None:
        # ``detail`` must be a constant, non-sensitive phrase chosen by library code.
        self.category = Category(category)
        self.detail = detail
        super().__init__(f"{self.category.value}: {detail}" if detail else self.category.value)

    @property
    def outcome(self) -> Outcome:
        return outcome_for(self.category)

    def __repr__(self) -> str:
        return f"E2EEError({self.category.value!r}, {self.detail!r})"


class DecodeError(E2EEError):
    def __init__(self, detail: str = "malformed encoding", category: Category = Category.INVALID_ENCODING) -> None:
        super().__init__(category, detail)


class StorageError(E2EEError):
    def __init__(self, detail: str = "storage unavailable", category: Category = Category.STORAGE_FAILURE) -> None:
        super().__init__(category, detail)
