package us.voidpoint.arqs.e2ee.review

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import us.voidpoint.arqs.e2ee.ErrorCategory
import us.voidpoint.arqs.e2ee.InspectedInvitation
import us.voidpoint.arqs.e2ee.InspectedResponse
import us.voidpoint.arqs.e2ee.OpenResult
import us.voidpoint.arqs.e2ee.PairingApproval
import us.voidpoint.arqs.e2ee.Party
import us.voidpoint.arqs.e2ee.ReceiveOutcome
import us.voidpoint.arqs.e2ee.DeferredEnvelopes
import us.voidpoint.arqs.e2ee.expectError
import us.voidpoint.arqs.e2ee.pair
import us.voidpoint.arqs.e2ee.store.ClockRecord
import us.voidpoint.arqs.e2ee.store.RelationshipState
import us.voidpoint.arqs.e2ee.store.SecurityStore
import us.voidpoint.arqs.e2ee.store.StoreTransaction
import us.voidpoint.arqs.e2ee.store.TransactionBody
import us.voidpoint.arqs.e2ee.testing.AppDataTransaction
import us.voidpoint.arqs.e2ee.testing.InMemorySecurityStore
import us.voidpoint.arqs.e2ee.testing.TestClock
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Proxy
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Exploratory tests from an independent AI-assisted adversarial review (not a professional audit).
 * Each test PASSES when the reviewed weakness is present (i.e. it demonstrates the behaviour).
 */
class ReviewFindingsTest {

    /** Wraps a store; optionally makes a named StoreTransaction op wait on a barrier, or hides the clock record. */
    class HookStore(private val d: SecurityStore) : SecurityStore {
        @Volatile var barrier: CyclicBarrier? = null
        @Volatile var barrierOp: String = ""
        @Volatile var hideClock = false
        override fun <T> inTransaction(body: TransactionBody<T>): T = d.inTransaction { tx -> body.run(wrap(tx)) }
        private fun wrap(tx: StoreTransaction): StoreTransaction {
            val ifaces = if (tx is AppDataTransaction) arrayOf(StoreTransaction::class.java, AppDataTransaction::class.java)
            else arrayOf(StoreTransaction::class.java)
            return Proxy.newProxyInstance(javaClass.classLoader, ifaces) { _, m, args ->
                if (hideClock && m.name == "readClock") return@newProxyInstance null
                if (m.name == barrierOp) barrier?.await(10, TimeUnit.SECONDS)
                try { m.invoke(tx, *(args ?: emptyArray())) } catch (e: InvocationTargetException) { throw e.targetException }
            } as StoreTransaction
        }
    }

    private fun optimisticParty(clock: TestClock = TestClock()): Pair<Party, HookStore> {
        val hs = HookStore(InMemorySecurityStore(InMemorySecurityStore.Isolation.OPTIMISTIC))
        return Party(clock = clock, store = hs) to hs
    }

    /**
     * R1: SecurityStore's contract allows "at least replay-key uniqueness at commit" isolation. Under such
     * a store, a revocation that COMMITS while the acceptance transaction is open does not stop the
     * acceptance from committing afterwards (§8.1 step 6 / §9 violated).
     */
    @Test
    fun revocationCommittedDuringAcceptanceIsIgnoredUnderContractPermittedIsolation() {
        val a = Party()
        val (b, _) = optimisticParty()
        val p = pair(a, b)
        val env = a.e.seal(p.relationshipId, "hello".toByteArray()).envelopeBytes()
        val vm = b.e.open(env).verifiedMessage!!
        val res = b.e.acceptVerified(vm) { tx, m ->
            val t = Thread { assertTrue(b.e.revokeRelationship(p.relationshipId)) }
            t.start(); t.join() // revocation fully committed before our commit
            assertEquals(RelationshipState.REVOKED, b.e.relationships().single().state)
            (tx as AppDataTransaction).putAppData("inbox/1", m.payload())
        }
        assertEquals(ReceiveOutcome.ACCEPTED, res.outcome, "acceptance committed after revocation committed")
        assertEquals(RelationshipState.REVOKED, b.e.relationships().single().state)
    }

    /**
     * R2a: same isolation level: two different responses to ONE invitation complete concurrently;
     * both succeed, yielding two ACTIVE relationships from a single-use invitation.
     */
    @Test
    fun singleUseInvitationConsumedTwiceUnderContractPermittedIsolation() {
        val (a, hs) = optimisticParty()
        val b = Party(); val c = Party()
        val inv = a.e.createInvitation()
        fun respond(x: Party): InspectedResponse {
            val ii = x.e.inspect(inv.text()) as InspectedInvitation
            val acc = x.e.acceptInvitation(ii, PairingApproval.of(ii.peerIdentityId))
            return a.e.inspect(acc.responseText()) as InspectedResponse
        }
        val rb = respond(b); val rc = respond(c)
        hs.barrierOp = "listRelationships"; hs.barrier = CyclicBarrier(2)
        val pool = Executors.newFixedThreadPool(2)
        val f1 = pool.submit<Any> { a.e.completePairing(rb, PairingApproval.of(rb.peerIdentityId)) }
        val f2 = pool.submit<Any> { a.e.completePairing(rc, PairingApproval.of(rc.peerIdentityId)) }
        f1.get(20, TimeUnit.SECONDS); f2.get(20, TimeUnit.SECONDS)
        pool.shutdown(); hs.barrier = null
        val active = a.e.relationships().filter { it.state == RelationshipState.ACTIVE }
        assertEquals(2, active.size, "one PENDING invitation produced two ACTIVE relationships")
    }

    /** R2b: B accepts two invitations from the same peer concurrently -> two ACTIVE relationships with one peer (§6.4). */
    @Test
    fun twoActiveRelationshipsWithSamePeerUnderContractPermittedIsolation() {
        val a = Party()
        val (b, hs) = optimisticParty()
        val i1 = b.e.inspect(a.e.createInvitation().text()) as InspectedInvitation
        val i2 = b.e.inspect(a.e.createInvitation().text()) as InspectedInvitation
        hs.barrierOp = "listRelationships"; hs.barrier = CyclicBarrier(2)
        val pool = Executors.newFixedThreadPool(2)
        val f1 = pool.submit<Any> { b.e.acceptInvitation(i1, PairingApproval.of(i1.peerIdentityId)) }
        val f2 = pool.submit<Any> { b.e.acceptInvitation(i2, PairingApproval.of(i2.peerIdentityId)) }
        f1.get(20, TimeUnit.SECONDS); f2.get(20, TimeUnit.SECONDS)
        pool.shutdown(); hs.barrier = null
        val active = b.e.relationships().filter { it.state == RelationshipState.ACTIVE }
        assertEquals(2, active.size)
        assertEquals(1, active.map { it.peerIdentityId }.toSet().size, "both ACTIVE relationships are with the same peer")
    }

    /**
     * R3: DeferredEnvelopes.offer() does not bind the OpenResult to the envelope bytes: any
     * PAIRING_DEFERRED result admits arbitrary bytes (that never passed §8.2.1) into custody.
     */
    @Test
    fun offerStoresBytesThatNeverPassedPreDeferralValidation() {
        val a = Party(); val b = Party()
        val inv = a.e.createInvitation()
        val ii = b.e.inspect(inv.text()) as InspectedInvitation
        val acc = b.e.acceptInvitation(ii, PairingApproval.of(ii.peerIdentityId))
        val early = b.e.seal(acc.relationshipId, "early".toByteArray()).envelopeBytes()
        val r = a.e.open(early)
        assertEquals(OpenResult.Status.PAIRING_DEFERRED, r.status)
        val garbage = ByteArray(4000) { 0x41 }
        assertEquals(OpenResult.Status.PERMANENT_REJECT, a.e.open(garbage).status)
        val d = a.e.deferredEnvelopes().offer(garbage, r)
        assertEquals(DeferredEnvelopes.Decision.STORED, d, "garbage admitted into deferral custody")
        assertEquals(1, a.e.deferredEnvelopes().entries().size)
    }

    /**
     * R4: a missing clock record is treated as a fresh store (high-water = Long.MIN_VALUE) rather than
     * corrupt state, so clock rollback detection silently disappears (Python reports STATE_CORRUPT).
     */
    @Test
    fun missingClockRecordSilentlyDisablesRollbackDetection() {
        val clock = TestClock()
        val hs = HookStore(InMemorySecurityStore())
        val a = Party(clock = clock, store = hs)
        a.e.createInvitation()
        clock.wall -= 30L * 24 * 3600 * 1000 // 30 days back
        hs.hideClock = true
        a.e.createInvitation() // no CLOCK_UNRELIABLE
        hs.hideClock = false
        // control: with the record present the same rollback is detected
        val clock2 = TestClock(); val b = Party(clock = clock2)
        b.e.createInvitation(); clock2.wall -= 30L * 24 * 3600 * 1000
        expectError(ErrorCategory.CLOCK_UNRELIABLE) { b.e.createInvitation() }
    }

    /**
     * R5: unauthenticated inbound traffic ratchets the invitation high-water mark even when NO invitation
     * is pending. A transient forward clock excursion during which any unknown-relationship envelope
     * arrives later blocks createInvitation until explicit acknowledgment.
     */
    @Test
    fun unauthenticatedEnvelopeRatchetsHighWaterWithoutPendingInvitations() {
        val clock = TestClock()
        val a = Party(clock = clock); val c = Party()
        val inner = us.voidpoint.arqs.e2ee.internal.Wire.encodeMessagePayload(
            us.voidpoint.arqs.e2ee.CTX, ByteArray(32) { 7 }, c.id.toByteArray(), a.id.toByteArray(), ByteArray(16) { 1 }, ByteArray(1))
        val toA = us.voidpoint.arqs.e2ee.encryptTo(a.e.publicIdentity, c.signInner(inner))
        val tenYears = 10L * 365 * 24 * 3600 * 1000
        clock.wall += tenYears // device clock briefly far ahead (e.g. before NTP sync)
        assertEquals(OpenResult.Status.PERMANENT_REJECT, a.e.open(toA).status) // no pending invitation
        clock.wall -= tenYears // clock corrected
        // No invitation operation happened during the excursion, yet the mark was ratcheted by the
        // unauthenticated input and now blocks invitation creation until explicit acknowledgment.
        expectError(ErrorCategory.CLOCK_UNRELIABLE) { a.e.createInvitation() }
    }

    /**
     * R7: a deferred envelope whose reprocessing is TRANSIENT (application handler or storage failure)
     * is DELETED by reprocess()'s final sweep once its invitation is CONSUMED. The carrier already
     * released server custody (ARQS `received`), so the authenticated message is lost permanently.
     */
    @Test
    fun transientFailureDuringReprocessDeletesOnlyCustodyCopy() {
        val a = Party(); val b = Party()
        val inv = a.e.createInvitation()
        val ii = b.e.inspect(inv.text()) as InspectedInvitation
        val acc = b.e.acceptInvitation(ii, PairingApproval.of(ii.peerIdentityId))
        val early = b.e.seal(acc.relationshipId, "early but legitimate".toByteArray()).envelopeBytes()
        val r = a.e.open(early)
        assertEquals(DeferredEnvelopes.Decision.STORED, a.e.deferredEnvelopes().offer(early, r))
        val ir = a.e.inspect(acc.responseText()) as InspectedResponse
        a.e.completePairing(ir, PairingApproval.of(ir.peerIdentityId))
        assertEquals(1, a.e.deferredEnvelopes().entries().size, "entry retained awaiting reprocess")
        val out = a.e.deferredEnvelopes().reprocess { _, _ -> throw java.io.IOException("inbox DB busy") }
        assertEquals(ReceiveOutcome.TRANSIENT, out.single().outcome)
        assertEquals(0, a.e.deferredEnvelopes().entries().size, "TRANSIENT entry was deleted")
        assertEquals(0, a.e.deferredEnvelopes().reprocess { _, _ -> }.size, "nothing left to retry: message lost")
    }

    /**
     * R8 (spec composition): X25519 possession is never proven at pairing (§6.5), but §6.4 rejects reuse
     * of either key across distinct known peer identities INCLUDING tombstones. An attacker E that the
     * victim A pairs with once (even briefly) can embed B's public X25519 key (from any of B's public
     * artifacts) in E's own self-signed identity. A then can never pair with B (either direction), even
     * after revoking E, until A or B resets its identity.
     */
    @Test
    fun x25519KeySquattingPermanentlyBlocksFuturePairing() {
        val a = Party(); val b = Party(); val e = Party()
        val bX = b.e.publicIdentity.x25519PublicKey()
        val eEd = e.e.publicIdentity.ed25519PublicKey()
        // E answers A's invitation with identity (B's X25519, E's Ed25519), self-signed by E.
        val inv = a.e.createInvitation()
        val ii = e.e.inspect(inv.text()) as InspectedInvitation
        val W = us.voidpoint.arqs.e2ee.internal.Wire
        val payload = W.encodeResponsePayload(ii.invitationId.toByteArray(), ii.invitationHash.toByteArray(),
            us.voidpoint.arqs.e2ee.CTX, bX, eEd)
        val resp = e.signInner(payload)
        val ir = a.e.inspectBytes(resp) as InspectedResponse
        val squat = a.e.completePairing(ir, PairingApproval.of(ir.peerIdentityId))
        assertTrue(a.e.revokeRelationship(squat.relationshipId))
        // Later, the genuine B tries to pair with A in either direction: permanently rejected.
        val binv = a.e.inspect(b.e.createInvitation().text()) as InspectedInvitation
        expectError(ErrorCategory.KEY_REUSE) { a.e.acceptInvitation(binv, PairingApproval.of(binv.peerIdentityId)) }
        val inv2 = a.e.createInvitation()
        val i2 = b.e.inspect(inv2.text()) as InspectedInvitation
        val acc = b.e.acceptInvitation(i2, PairingApproval.of(i2.peerIdentityId))
        val r2 = a.e.inspect(acc.responseText()) as InspectedResponse
        expectError(ErrorCategory.KEY_REUSE) { a.e.completePairing(r2, PairingApproval.of(r2.peerIdentityId)) }
    }
}
