package us.voidpoint.arqs.e2ee.testing

import com.google.gson.JsonObject
import us.voidpoint.arqs.e2ee.E2ee
import us.voidpoint.arqs.e2ee.E2eeConfig
import us.voidpoint.arqs.e2ee.codec.WireCodec
import us.voidpoint.arqs.e2ee.store.ClockRecord
import us.voidpoint.arqs.e2ee.store.IdentityRecord
import us.voidpoint.arqs.e2ee.store.InvitationRecord
import us.voidpoint.arqs.e2ee.store.InvitationState
import us.voidpoint.arqs.e2ee.store.RelationshipRecord
import us.voidpoint.arqs.e2ee.store.RelationshipState
import us.voidpoint.arqs.e2ee.store.ResponderRecord
import us.voidpoint.arqs.e2ee.store.ResponderState
import us.voidpoint.arqs.e2ee.store.Role
import us.voidpoint.arqs.e2ee.store.StoreTransaction
import us.voidpoint.arqs.e2ee.store.TerminalReason
import us.voidpoint.arqs.e2ee.testing.VectorSupport.T0
import us.voidpoint.arqs.e2ee.testing.VectorSupport.unhex

/**
 * TEST-ONLY: materialises the named receiver states of `test-vectors/v1/valid.json` (`states`) as
 * fresh in-memory stores and loads the PRODUCTION engine on them with the fixture identity.
 * The wall clock is [T0] (fixed; invitations are unexpired, created at T0 - 1 s with a 24 h
 * lifetime and no monotonic domain).
 */
public class FixtureReceivers(private val valid: JsonObject) {
    private val ctx: String = valid["context"].asString
    private fun ident(n: String): JsonObject =
        valid["identities"].asJsonObject[n]?.asJsonObject ?: throw IllegalArgumentException("unknown identity $n")
    private fun b(o: JsonObject, k: String) = unhex(o[k].asString)

    /** A loaded engine plus handles for assertions. */
    public class Receiver internal constructor(
        public val engine: E2ee,
        public val store: InMemorySecurityStore,
        public val clock: TestClock,
    )

    @JvmOverloads
    public fun receiver(name: String, state: String, maxPayloadBytes: Int? = null): Receiver {
        val me = ident(name)
        val protector = FixedKeysTestProtector(b(me, "x25519_private"), b(me, "ed25519_private_seed"))
        val store = InMemorySecurityStore()
        store.inTransaction { t ->
            t.writeIdentity(IdentityRecord(ctx, b(me, "x25519_public"), b(me, "ed25519_public"), FixedKeysTestProtector.MARKER, T0 - 10_000))
            t.writeClock(ClockRecord(T0 - 10_000, 0, false))
            populate(t, name, state)
        }
        val clock = TestClock(T0).also { it.domain = null }
        val cfg = if (maxPayloadBytes == null) E2eeConfig.defaults() else E2eeConfig.builder().maxPayloadBytes(maxPayloadBytes).build()
        return Receiver(E2ee.load(store, protector, cfg, clock), store, clock)
    }

    private fun populate(t: StoreTransaction, r: String, state: String) {
        fun need(vararg ok: String) { require(r in ok) { "state $state is not defined for receiver $r" } }
        when (state) {
            "B-fresh" -> need("B")
            "C-fresh" -> need("C")
            "A-pending" -> { need("A"); pending(t, valid["invitation"].asJsonObject) }
            "paired" -> { need("A", "B"); rel1(t, r, revoked = false) }
            "paired-plus-pending" -> { need("A", "B"); rel1(t, r, revoked = false); if (r == "B") pendingOwn(t, "B") }
            "paired-revoked" -> { need("A", "B"); rel1(t, r, revoked = true) }
            "paired-revoked-plus-pending" -> { need("B"); rel1(t, r, revoked = true); pendingOwn(t, "B") }
            "B-unpaired-pending" -> { need("B"); pendingOwn(t, "B") }
            "C-unpaired-pending" -> { need("C"); pendingOwn(t, "C") }
            "B-two-relationships" -> { need("B"); rel1(t, r, revoked = false); rel2(t) }
            else -> throw IllegalArgumentException("unknown receiver state $state")
        }
    }

    private fun pendingOwn(t: StoreTransaction, owner: String) =
        pending(t, valid["pending_invitations"].asJsonObject[owner].asJsonObject)

    private fun pending(t: StoreTransaction, inv: JsonObject) {
        val life = 24L * 3600 * 1000
        t.writeInvitation(InvitationRecord(b(inv, "invitation_id"), ctx, b(inv, "signed_bytes"), T0 - 1000, T0 - 1000 + life, life,
            null, 0, InvitationState.PENDING, TerminalReason.NONE, null, null))
    }

    private fun relRecord(relId: ByteArray, peer: JsonObject, role: Role, revoked: Boolean) = RelationshipRecord(
        relId, b(peer, "identity_id"), b(peer, "x25519_public"), b(peer, "ed25519_public"), ctx, WireCodec.PROFILE, role,
        if (revoked) RelationshipState.REVOKED else RelationshipState.ACTIVE, T0 - 5000, if (revoked) T0 - 2000 else 0,
    )

    /** `valid.relationship` (A initiator, B responder) from receiver [r]'s side, with its pairing records. */
    private fun rel1(t: StoreTransaction, r: String, revoked: Boolean) {
        val relId = unhex(valid["relationship"].asJsonObject["relationship_id"].asString)
        val inv = valid["invitation"].asJsonObject; val resp = valid["response"].asJsonObject
        if (r == "A") {
            t.writeRelationship(relRecord(relId, ident("B"), Role.INITIATOR, revoked))
            val life = 24L * 3600 * 1000
            t.writeInvitation(InvitationRecord(b(inv, "invitation_id"), ctx, b(inv, "signed_bytes"), T0 - 6000, T0 - 6000 + life, life,
                null, 0, InvitationState.CONSUMED, TerminalReason.NONE, b(resp, "signed_bytes"), relId))
        } else {
            t.writeRelationship(relRecord(relId, ident("A"), Role.RESPONDER, revoked))
            t.writeResponder(ResponderRecord(b(inv, "sha256"), b(ident("A"), "identity_id"), ctx, b(inv, "invitation_id"),
                b(inv, "signed_bytes"), b(resp, "signed_bytes"), relId, if (revoked) ResponderState.REVOKED else ResponderState.RESPONDED))
        }
    }

    /** `valid.relationship_2` (C initiator, B responder) at receiver B. */
    private fun rel2(t: StoreTransaction) {
        val r2 = valid["relationship_2"].asJsonObject
        val relId = unhex(r2["relationship_id"].asString)
        val inv = r2["invitation"].asJsonObject; val resp = r2["response"].asJsonObject
        t.writeRelationship(relRecord(relId, ident("C"), Role.RESPONDER, false))
        t.writeResponder(ResponderRecord(b(inv, "sha256"), b(ident("C"), "identity_id"), ctx, b(inv, "invitation_id"),
            b(inv, "signed_bytes"), b(resp, "signed_bytes"), relId, ResponderState.RESPONDED))
    }
}
