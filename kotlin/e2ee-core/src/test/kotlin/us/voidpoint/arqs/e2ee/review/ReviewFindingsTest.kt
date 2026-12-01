package us.voidpoint.arqs.e2ee.review

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import us.voidpoint.arqs.e2ee.DeferredEnvelopes
import us.voidpoint.arqs.e2ee.E2eeConfig
import us.voidpoint.arqs.e2ee.E2eeException
import us.voidpoint.arqs.e2ee.ErrorCategory
import us.voidpoint.arqs.e2ee.IdentityId
import us.voidpoint.arqs.e2ee.InspectedInvitation
import us.voidpoint.arqs.e2ee.InspectedResponse
import us.voidpoint.arqs.e2ee.OpenResult
import us.voidpoint.arqs.e2ee.PairingApproval
import us.voidpoint.arqs.e2ee.Party
import us.voidpoint.arqs.e2ee.ReceiveOutcome
import us.voidpoint.arqs.e2ee.RelationshipId
import us.voidpoint.arqs.e2ee.encryptTo
import us.voidpoint.arqs.e2ee.expectError
import us.voidpoint.arqs.e2ee.internal.Wire
import us.voidpoint.arqs.e2ee.pair
import us.voidpoint.arqs.e2ee.store.RelationshipState
import us.voidpoint.arqs.e2ee.store.SecurityStore
import us.voidpoint.arqs.e2ee.store.StoreTransaction
import us.voidpoint.arqs.e2ee.store.TransactionBody
import us.voidpoint.arqs.e2ee.testing.AppDataTransaction
import us.voidpoint.arqs.e2ee.testing.InMemorySecurityStore
import us.voidpoint.arqs.e2ee.testing.TestClock
import us.voidpoint.arqs.e2ee.testing.TestInbox
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Proxy
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Regression tests for the independent AI-assisted adversarial review (not a professional audit),
 * findings KR-R1..R8 (docs/findings/kotlin.md K-19..K-26). The review's original tests PASSED while
 * each weakness was present; these are inverted and assert the fixed behaviour. KR-R8 was resolved
 * normatively in Rev 4 §6.4 (user-approved 2026-11-30); its tests assert the Rev 4 rule.
 */
class ReviewFindingsTest {

    /**
     * Wraps a store; can make the first `parties` calls of a named [StoreTransaction] method wait on
     * a shared barrier (forcing transactions to overlap), or hide the clock record.
     */
    class HookStore(val inner: SecurityStore) : SecurityStore {
        @Volatile private var barrier: CyclicBarrier? = null
        @Volatile private var barrierOp: String = ""
        private val remaining = AtomicInteger(0)
        @Volatile var hideClock = false

        fun armBarrier(op: String, parties: Int) {
            barrier = CyclicBarrier(parties); remaining.set(parties); barrierOp = op
        }

        override fun <T> inTransaction(body: TransactionBody<T>): T = inner.inTransaction { tx -> body.run(wrap(tx)) }
        private fun wrap(tx: StoreTransaction): StoreTransaction {
            val ifaces = if (tx is AppDataTransaction) arrayOf(StoreTransaction::class.java, AppDataTransaction::class.java)
            else arrayOf(StoreTransaction::class.java)
            return Proxy.newProxyInstance(javaClass.classLoader, ifaces) { _, m, args ->
                if (hideClock && m.name == "readClock") return@newProxyInstance null
                if (m.name == barrierOp && remaining.getAndDecrement() > 0) barrier?.await(10, TimeUnit.SECONDS)
                try { m.invoke(tx, *(args ?: emptyArray())) } catch (e: InvocationTargetException) { throw e.targetException }
            } as StoreTransaction
        }
    }

    private fun optimisticParty(clock: TestClock = TestClock()): Pair<Party, HookStore> {
        val hs = HookStore(InMemorySecurityStore(InMemorySecurityStore.Isolation.OPTIMISTIC))
        return Party(clock = clock, store = hs) to hs
    }

    private fun mem(hs: HookStore) = hs.inner as InMemorySecurityStore

    /** An envelope to [to] for an unknown relationship (exercises the deferral decision path). */
    private fun unknownRelationshipEnvelope(to: Party, from: Party = Party()): ByteArray {
        val inner = Wire.encodeMessagePayload(
            us.voidpoint.arqs.e2ee.CTX, ByteArray(32) { 7 }, from.id.toByteArray(), to.id.toByteArray(), ByteArray(16) { 1 }, ByteArray(1))
        return encryptTo(to.e.publicIdentity, from.signInner(inner))
    }

    // ------------------------------------------------------------------------------- KR-R1

    /**
     * KR-R1: a revocation that COMMITS while the acceptance transaction is open (snapshot isolation)
     * must win: the acceptance conflicts on the per-relationship version row, re-runs and sees REVOKED.
     */
    @Test
    fun r1_revocationCommittedDuringAcceptanceWinsUnderSnapshotIsolation() {
        val a = Party()
        val (b, hs) = optimisticParty()
        val p = pair(a, b)
        val env = a.e.seal(p.relationshipId, "hello".toByteArray()).envelopeBytes()
        val vm = b.e.open(env).verifiedMessage!!
        val calls = AtomicInteger()
        val res = b.e.acceptVerified(vm) { tx, m ->
            if (calls.incrementAndGet() == 1) {
                val t = Thread { assertTrue(b.e.revokeRelationship(p.relationshipId)) }
                t.start(); t.join() // revocation fully committed before our commit attempt
                assertEquals(RelationshipState.REVOKED, b.e.relationships().single().state)
            }
            (tx as AppDataTransaction).putAppData("inbox/1", m.payload())
        }
        assertEquals(ReceiveOutcome.PERMANENT_REJECT, res.outcome, "acceptance must not commit after a committed revocation")
        assertEquals(ErrorCategory.PEER_REVOKED, res.category)
        assertEquals(1, calls.get(), "the re-run transaction rejects before calling the handler")
        assertEquals(0, mem(hs).snapshot().replayCount())
        assertNull(mem(hs).snapshot().appData("inbox/1"), "the handler's write was rolled back")
    }

    /**
     * Negative control: the same interleaving against a snapshot store that ignores the engine's
     * conflict points (does not implement `bumpVersion` as a conflicting row write) lets the
     * acceptance commit. This is why SecurityStore option (b) requires real version rows.
     */
    @Test
    fun r1_negativeControl_snapshotStoreWithoutVersionConflictsIsNonConforming() {
        val a = Party()
        val (b, hs) = optimisticParty()
        mem(hs).honourVersionConflicts = false
        val p = pair(a, b)
        val vm = b.e.open(a.e.seal(p.relationshipId, "x".toByteArray()).envelopeBytes()).verifiedMessage!!
        val res = b.e.acceptVerified(vm) { _, _ ->
            val t = Thread { b.e.revokeRelationship(p.relationshipId) }
            t.start(); t.join()
        }
        assertEquals(ReceiveOutcome.ACCEPTED, res.outcome)
    }

    // ------------------------------------------------------------------------------- KR-R2

    /** KR-R2a: two different responses to ONE invitation completed concurrently: exactly one wins. */
    @Test
    fun r2a_singleUseInvitationCannotBeConsumedTwiceUnderSnapshotIsolation() {
        val (a, hs) = optimisticParty()
        val b = Party(); val c = Party()
        val inv = a.e.createInvitation()
        fun respond(x: Party): InspectedResponse {
            val ii = x.e.inspect(inv.text()) as InspectedInvitation
            val acc = x.e.acceptInvitation(ii, PairingApproval.of(ii.peerIdentityId))
            return a.e.inspect(acc.responseText()) as InspectedResponse
        }
        val rb = respond(b); val rc = respond(c)
        hs.armBarrier("listRelationships", 2) // both transactions have read PENDING before either commits
        val pool = Executors.newFixedThreadPool(2)
        val results = listOf(rb, rc).map { r ->
            pool.submit<Any> {
                try { a.e.completePairing(r, PairingApproval.of(r.peerIdentityId)) } catch (e: E2eeException) { e.category }
            }
        }.map { it.get(20, TimeUnit.SECONDS) }
        pool.shutdown()
        val active = a.e.relationships().filter { it.state == RelationshipState.ACTIVE }
        assertEquals(1, active.size, "one PENDING invitation must produce at most one ACTIVE relationship")
        assertEquals(ErrorCategory.PAIRING_ALREADY_USED, results.single { it is ErrorCategory }, results.toString())
    }

    /** KR-R2b: B accepts two invitations from the same peer concurrently: at most one ACTIVE relationship. */
    @Test
    fun r2b_atMostOneActiveRelationshipPerPeerUnderSnapshotIsolation() {
        val a = Party()
        val (b, hs) = optimisticParty()
        val i1 = b.e.inspect(a.e.createInvitation().text()) as InspectedInvitation
        val i2 = b.e.inspect(a.e.createInvitation().text()) as InspectedInvitation
        hs.armBarrier("listRelationships", 2)
        val pool = Executors.newFixedThreadPool(2)
        val results = listOf(i1, i2).map { i ->
            pool.submit<Any> {
                try { b.e.acceptInvitation(i, PairingApproval.of(i.peerIdentityId)) } catch (e: E2eeException) { e.category }
            }
        }.map { it.get(20, TimeUnit.SECONDS) }
        pool.shutdown()
        val active = b.e.relationships().filter { it.state == RelationshipState.ACTIVE }
        assertEquals(1, active.size, results.toString())
        assertEquals(ErrorCategory.PAIRING_CONFLICT, results.single { it is ErrorCategory })
    }

    // ------------------------------------------------------------------------------- KR-R3

    /** KR-R3: offer() only admits the exact bytes the PAIRING_DEFERRED result was issued for. */
    @Test
    fun r3_offerRejectsBytesNotBoundToTheDeferredResult() {
        val a = Party(); val b = Party()
        val inv = a.e.createInvitation()
        val ii = b.e.inspect(inv.text()) as InspectedInvitation
        val acc = b.e.acceptInvitation(ii, PairingApproval.of(ii.peerIdentityId))
        val early = b.e.seal(acc.relationshipId, "early".toByteArray()).envelopeBytes()
        val r = a.e.open(early)
        assertEquals(OpenResult.Status.PAIRING_DEFERRED, r.status)
        val garbage = ByteArray(4000) { 0x41 }
        assertEquals(OpenResult.Status.PERMANENT_REJECT, a.e.open(garbage).status)
        assertEquals(DeferredEnvelopes.Decision.NOT_DEFERRABLE, a.e.deferredEnvelopes().offer(garbage, r))
        assertEquals(0, a.e.deferredEnvelopes().entries().size)
        // A result issued by another engine instance over the same store is not accepted either.
        val reloaded = us.voidpoint.arqs.e2ee.E2ee.load(a.store, a.protector, a.config, a.clock)
        assertEquals(DeferredEnvelopes.Decision.NOT_DEFERRABLE, reloaded.deferredEnvelopes().offer(early, r))
        // The genuine pairing of result and bytes still works.
        assertEquals(DeferredEnvelopes.Decision.STORED, a.e.deferredEnvelopes().offer(early, r))
        assertEquals(1, a.e.deferredEnvelopes().entries().size)
    }

    // ------------------------------------------------------------------------------- KR-R4

    /** KR-R4: a missing clock record while the identity exists is corrupt state (IDENTITY_UNAVAILABLE). */
    @Test
    fun r4_missingClockRecordIsCorruptState() {
        val clock = TestClock()
        val hs = HookStore(InMemorySecurityStore())
        val a = Party(clock = clock, store = hs)
        val inv = a.e.createInvitation()
        val env = unknownRelationshipEnvelope(a)
        clock.wall -= 30L * 24 * 3600 * 1000 // a rollback that must not go unnoticed
        hs.hideClock = true
        expectError(ErrorCategory.IDENTITY_UNAVAILABLE) { a.e.createInvitation() }
        expectError(ErrorCategory.IDENTITY_UNAVAILABLE) { a.e.acknowledgeClockCorrection() }
        val b = Party()
        val ii = b.e.inspect(inv.text()) as InspectedInvitation
        val acc = b.e.acceptInvitation(ii, PairingApproval.of(ii.peerIdentityId))
        val ir = a.e.inspect(acc.responseText()) as InspectedResponse
        expectError(ErrorCategory.IDENTITY_UNAVAILABLE) { a.e.completePairing(ir, PairingApproval.of(ir.peerIdentityId)) }
        assertEquals(OpenResult.Status.IDENTITY_UNAVAILABLE, a.e.open(env).status)
        // control: with the record present the same rollback is detected as such
        hs.hideClock = false
        expectError(ErrorCategory.CLOCK_UNRELIABLE) { a.e.createInvitation() }
    }

    // ------------------------------------------------------------------------------- KR-R5

    /** KR-R5: unauthenticated inbound traffic compares against, but never advances, the high-water mark. */
    @Test
    fun r5_receivePathNeverAdvancesHighWaterMark() {
        val clock = TestClock()
        val store = InMemorySecurityStore()
        val a = Party(clock = clock, store = store)
        val toA = unknownRelationshipEnvelope(a)
        fun mark() = store.inTransaction { it.readClock()!!.highWaterMillis }
        val markBefore = mark()
        val tenYears = 10L * 365 * 24 * 3600 * 1000
        clock.wall += tenYears // device clock briefly far ahead (e.g. before NTP sync)
        assertEquals(OpenResult.Status.PERMANENT_REJECT, a.e.open(toA).status) // no pending invitation
        a.e.deferredEnvelopes().sweep(); a.e.deferredEnvelopes().entries()
        assertEquals(markBefore, mark(), "receive/deferral paths must not advance the mark")
        clock.wall -= tenYears // clock corrected
        a.e.createInvitation() // not blocked
        // With a PENDING invitation, an unknown-relationship envelope is deferred, still without advancing.
        val markAfterCreate = mark()
        clock.advance(60_000)
        val deferred = a.e.open(toA)
        assertEquals(OpenResult.Status.PAIRING_DEFERRED, deferred.status)
        assertEquals(DeferredEnvelopes.Decision.STORED, a.e.deferredEnvelopes().offer(toA, deferred))
        assertEquals(markAfterCreate, mark())
        // The receive path still compares: a real rollback below the mark is detected there too.
        clock.wall = markAfterCreate - 1
        assertEquals(OpenResult.Status.PERMANENT_REJECT, a.e.open(unknownRelationshipEnvelope(a)).status)
        assertTrue(store.inTransaction { it.readClock()!!.awaitingAcknowledgment })
    }

    // ------------------------------------------------------------------------------- KR-R6

    /**
     * KR-R6: acceptVerified uses the canonical tuple captured by open(). Even if the (Kotlin-internal)
     * backing arrays of the caller-visible IDs are overwritten, the message is accepted under the
     * authenticated relationship and sender, and the handler sees the authenticated values.
     * (Java source cannot reach the backing arrays at all: see JavaInteropReviewTest.)
     */
    @Test
    fun r6_acceptVerifiedUsesCanonicalTupleNotCallerVisibleIds() {
        val a = Party(); val b = Party(); val c = Party()
        val ab = pair(a, b); val cb = pair(c, b)
        val vm = b.e.open(a.e.seal(ab.relationshipId, "from A".toByteArray()).envelopeBytes()).verifiedMessage!!
        System.arraycopy(cb.relationshipId.toByteArray(), 0, vm.relationshipId.raw(), 0, 32)
        System.arraycopy(c.id.toByteArray(), 0, vm.senderIdentityId.raw(), 0, 32)
        var seenRel: RelationshipId? = null
        var seenSender: IdentityId? = null
        val r = b.e.acceptVerified(vm) { _, m -> seenRel = m.relationshipId; seenSender = m.senderIdentityId }
        assertEquals(ReceiveOutcome.ACCEPTED, r.outcome)
        assertEquals(ab.relationshipId, seenRel)
        assertEquals(a.id, seenSender)
        val mid = vm.messageId.toByteArray()
        assertNotNull(b.store.inTransaction { it.readReplay(ab.relationshipId.toByteArray(), a.id.toByteArray(), mid) })
        assertNull(b.store.inTransaction { it.readReplay(cb.relationshipId.toByteArray(), c.id.toByteArray(), mid) })
    }

    // ------------------------------------------------------------------------------- KR-R7

    /** KR-R7: a TRANSIENT reprocess outcome keeps the only custody copy; a later reprocess delivers it. */
    @Test
    fun r7_transientReprocessKeepsCustodyUntilTerminalOutcome() {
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
        assertEquals(1, a.e.deferredEnvelopes().entries().size, "TRANSIENT entry must stay in custody")
        a.e.deferredEnvelopes().sweep()
        assertEquals(1, a.e.deferredEnvelopes().entries().size, "a plain sweep keeps it too")
        val inbox = TestInbox()
        val second = a.e.deferredEnvelopes().reprocess(inbox)
        assertEquals(ReceiveOutcome.ACCEPTED, second.single().outcome)
        assertEquals(0, a.e.deferredEnvelopes().entries().size)
        assertEquals(1, inbox.invocations.get())
    }

    /** KR-R7: a retained entry is still removed once its deadline passes (bounded custody). */
    @Test
    fun r7_retainedEntryExpiresAtDeadline() {
        val clock = TestClock()
        val a = Party(clock = clock); val b = Party()
        val ii = b.e.inspect(a.e.createInvitation().text()) as InspectedInvitation
        val acc = b.e.acceptInvitation(ii, PairingApproval.of(ii.peerIdentityId))
        val early = b.e.seal(acc.relationshipId, "x".toByteArray()).envelopeBytes()
        assertEquals(DeferredEnvelopes.Decision.STORED, a.e.deferredEnvelopes().offer(early, a.e.open(early)))
        val ir = a.e.inspect(acc.responseText()) as InspectedResponse
        a.e.completePairing(ir, PairingApproval.of(ir.peerIdentityId))
        a.e.deferredEnvelopes().reprocess { _, _ -> throw IllegalStateException("busy") }
        assertEquals(1, a.e.deferredEnvelopes().entries().size)
        clock.advance(E2eeConfig.defaults().maxDeferralMillis)
        assertEquals(0, a.e.deferredEnvelopes().entries().size)
    }

    // ------------------------------------------------------------------------------- KR-R8

    /** A completes pairing with a responder identity built from [x] (any bytes) and [signer]'s key. */
    private fun squat(a: Party, x: ByteArray, signer: Party): RelationshipId {
        val inv = a.e.createInvitation()
        val ii = signer.e.inspect(inv.text()) as InspectedInvitation
        val payload = Wire.encodeResponsePayload(ii.invitationId.toByteArray(), ii.invitationHash.toByteArray(),
            us.voidpoint.arqs.e2ee.CTX, x, signer.e.publicIdentity.ed25519PublicKey())
        val ir = a.e.inspectBytes(signer.signInner(payload)) as InspectedResponse
        return a.e.completePairing(ir, PairingApproval.of(ir.peerIdentityId)).relationshipId
    }

    private fun bPairsWithA(a: Party, b: Party): () -> Unit {
        val inv2 = a.e.createInvitation()
        val i2 = b.e.inspect(inv2.text()) as InspectedInvitation
        val acc = b.e.acceptInvitation(i2, PairingApproval.of(i2.peerIdentityId))
        val r2 = a.e.inspect(acc.responseText()) as InspectedResponse
        return { a.e.completePairing(r2, PairingApproval.of(r2.peerIdentityId)) }
    }

    /**
     * KR-R8 (Rev 4 §6.4). X25519 possession is never proven at pairing (§6.5). An attacker E that A
     * pairs with can embed B's public X25519 key in E's own self-signed identity. While E is ACTIVE,
     * B is rejected; once E is revoked, B may pair explicitly (Rev 3 blocked B permanently).
     */
    @Test
    fun r8_encryptionKeySquatterBlocksOnlyWhileActive() {
        val a = Party(); val b = Party(); val e = Party()
        val bX = b.e.publicIdentity.x25519PublicKey()
        val squatRel = squat(a, bX, e)
        val binv = a.e.inspect(b.e.createInvitation().text()) as InspectedInvitation
        expectError(ErrorCategory.KEY_REUSE) { a.e.acceptInvitation(binv, PairingApproval.of(binv.peerIdentityId)) }
        val completeB = bPairsWithA(a, b)
        expectError(ErrorCategory.KEY_REUSE) { completeB() }
        assertTrue(a.e.revokeRelationship(squatRel))
        completeB()
        val active = a.e.relationships().filter { it.state == RelationshipState.ACTIVE }
        assertEquals(b.id, active.single().peerIdentity.identityId)
        // B's key is now held by an ACTIVE peer again: a new squatter is rejected.
        expectError(ErrorCategory.KEY_REUSE) { squat(a, bX, Party()) }
    }

    /** Cross-type: E's unproven encryption key equals B's signing key; revoked E does not block B. */
    @Test
    fun r8_crossTypeSquatOfSigningKeyBlocksOnlyWhileActive() {
        val a = Party(); val e = Party()
        var b = Party()
        while (!us.voidpoint.arqs.e2ee.internal.X25519Policy.isAcceptable(b.e.publicIdentity.ed25519PublicKey())) b = Party()
        val squatRel = squat(a, b.e.publicIdentity.ed25519PublicKey(), e)
        val completeB = bPairsWithA(a, b)
        expectError(ErrorCategory.KEY_REUSE) { completeB() }
        assertTrue(a.e.revokeRelationship(squatRel))
        completeB()
    }

    /** The proven signing key of a revoked peer stays reserved, as a signing or encryption key. */
    @Test
    fun r8_historicalSigningKeyReuseStillRejected() {
        val a = Party()
        var b = Party()
        while (!us.voidpoint.arqs.e2ee.internal.X25519Policy.isAcceptable(b.e.publicIdentity.ed25519PublicKey())) b = Party()
        val rel = pair(a, b).relationshipId
        assertTrue(a.e.revokeRelationship(rel))
        expectError(ErrorCategory.KEY_REUSE) { squat(a, Party().e.publicIdentity.x25519PublicKey(), b) }
        expectError(ErrorCategory.KEY_REUSE) { squat(a, b.e.publicIdentity.ed25519PublicKey(), Party()) }
    }
}
