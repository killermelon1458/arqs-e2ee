"""TEST-ONLY helpers: build engines from fixed (published, test-only) private keys and
import pending invitation records. Never use these with real keys or production stores.
"""
from __future__ import annotations

from . import crypto, wire
from .api import _MINT, E2EE
from .clock import Clock
from .limits import Limits
from .store import InMemoryTestStore, _SqlStoreBase


def engine_from_keys(x25519_private: bytes, ed25519_seed: bytes, context: str, *, clock: Clock,
                     limits: Limits | None = None, store: _SqlStoreBase | None = None) -> E2EE:
    store = store or InMemoryTestStore()
    kem = crypto.KemPrivateKey(x25519_private)
    sig = crypto.SigningKey(ed25519_seed)
    ident = wire.Identity(kem.public, sig.public)
    ident.validate()
    lid = ident.identity_id
    kp = store.key_protector
    row = (lid, kem.public, sig.public, kp.protect(x25519_private, b"arqs-e2ee/x25519/" + lid),
           kp.protect(ed25519_seed, b"arqs-e2ee/ed25519/" + lid), wire.validate_context(context))
    now = clock.now_ms()
    with store.transaction() as t:
        E2EE._insert_identity(t, row, now)  # noqa: SLF001
    return E2EE(_MINT, store, clock, limits or Limits(), row)


def import_pending_invitation(engine: E2EE, signed_invitation: bytes, *, created_ms: int, lifetime_ms: int) -> bytes:
    """Insert a PENDING initiator record for an invitation signed by ``engine``'s identity."""
    inv = wire.parse_pairing_artifact(signed_invitation)
    assert isinstance(inv, wire.Invitation) and inv.identity.identity_id == engine.identity_id
    st = engine._store  # noqa: SLF001
    with st.transaction() as t:
        t.x("INSERT INTO invitation (lid,invitation_id,signed,context,created_ms,expires_ms,lifetime_ms,"
            "mono_domain,mono_created_ns,epoch,state) VALUES (?,?,?,?,?,?,?,NULL,NULL,1,'PENDING')",
            (engine.identity_id, inv.invitation_id, signed_invitation, inv.context, created_ms,
             created_ms + lifetime_ms, lifetime_ms))
    return inv.invitation_id
