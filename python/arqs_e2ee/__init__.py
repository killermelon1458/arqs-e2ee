"""ARQS E2EE Convention V1 (profile hpke-ed25519.v1) -- independent Python implementation.

Experimental development preview: not frozen, not audited.
"""
from .api import (AcceptResult, DeferralResult, E2EE, InspectResult, OpenResult, PairingResult, PeerInfo,
                  PublicIdentity, SealedMessage, VerifiedMessage)
from .clock import ManualClock, SystemClock
from .errors import Category, E2EEError, Outcome
from .limits import Limits
from .store import AesGcmKeyProtector, InMemoryTestStore, InsecurePlaintextKeys, KeyProtector, SqliteStore
from .text import decode_artifact, encode_artifact

__version__ = "0.1.0.dev0"
__all__ = [
    "AcceptResult", "AesGcmKeyProtector", "Category", "DeferralResult", "E2EE", "E2EEError", "InMemoryTestStore",
    "InsecurePlaintextKeys", "InspectResult", "KeyProtector", "Limits", "ManualClock", "OpenResult", "Outcome",
    "PairingResult", "PeerInfo", "PublicIdentity", "SealedMessage", "SqliteStore", "SystemClock", "VerifiedMessage",
    "decode_artifact", "encode_artifact",
]
