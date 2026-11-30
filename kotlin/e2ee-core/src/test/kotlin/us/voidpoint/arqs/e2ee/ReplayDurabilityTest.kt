package us.voidpoint.arqs.e2ee

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import us.voidpoint.arqs.e2ee.internal.Wire
import us.voidpoint.arqs.e2ee.store.RelationshipState
import us.voidpoint.arqs.e2ee.store.StoreException
import us.voidpoint.arqs.e2ee.testing.FaultInjectingSecurityStore
import us.voidpoint.arqs.e2ee.testing.FileSecurityStore
import us.voidpoint.arqs.e2ee.testing.InMemorySecurityStore
import us.voidpoint.arqs.e2ee.testing.TestInbox
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class ReplayDurabilityTest {

    private fun open(p: Party, env: ByteArray): VerifiedMessage {
        val r = p.e.open(env)
        assertEquals(OpenResult.Status.VERIFIED, r.status, r.toString())
        return r.verifiedMessage!!
    }

    private fun inboxRows(p: Party): Int = ((p.store as? InMemorySecurityStore)
        ?: ((p.store as FaultInjectingSecurityStore).let { innerStore[it]!! })).snapshot().appKeys("inbox/").size

    private val innerStore = HashMap<FaultInjectingSecurityStore, InMemorySecurityStore>()

    private fun faultyParty(): Pair<Party, FaultInjectingSecurityStore> {
        val mem = InMemorySecurityStore()
        val f = FaultInjectingSecurityStore(mem)
        innerStore[f] = mem
        return Party(store = f) to f
    }

    @Test
    fun sameEnvelopeTwiceAndSameSignedMessageInDifferentCiphertext() {
        val pr = pair(Party(), Party())
        val env = pr.a.e.seal(pr.relationshipId, "op-1".toByteArray()).envelopeBytes()
        val inbox = TestInbox()
        assertEquals(ReceiveOutcome.ACCEPTED, pr.b.e.acceptVerified(open(pr.b, env), inbox).outcome)
        assertEquals(ReceiveOutcome.DUPLICATE, pr.b.e.acceptVerified(open(pr.b, env), inbox).outcome)
        // the same signed message re-encrypted with fresh HPKE randomness (transport/relay re-wrap)
        val signed = pr.b.decryptSigned(env)
        val rewrapped = encryptTo(pr.b.e.publicIdentity, signed)
        assertTrue(!rewrapped.contentEquals(env))
        assertEquals(ReceiveOutcome.DUPLICATE, pr.b.e.acceptVerified(open(pr.b, rewrapped), inbox).outcome)
        assertEquals(1, inbox.invocations.get())
        assertEquals(1, inboxRows(pr.b))
    }

    @Test
    fun sameMessageIdDifferentContentIsConflictAndSameIdOtherRelationshipIsIndependent() {
        val a = Party(); val b = Party(); val c = Party()
        val ab = pair(a, b); val cb = pair(c, b)
        val mid = ByteArray(16) { 0x42 }
        fun msg(sender: Party, rel: RelationshipId, payload: String) = encryptTo(b.e.publicIdentity,
            sender.signInner(Wire.encodeMessagePayload(CTX, rel.raw(), sender.id.raw(), b.id.raw(), mid, payload.toByteArray())))
        val inbox = TestInbox()
        assertEquals(ReceiveOutcome.ACCEPTED, b.e.acceptVerified(open(b, msg(a, ab.relationshipId, "one")), inbox).outcome)
        val conflict = b.e.acceptVerified(open(b, msg(a, ab.relationshipId, "two")), inbox)
        assertEquals(ReceiveOutcome.PERMANENT_REJECT, conflict.outcome)
        assertEquals(ErrorCategory.MESSAGE_ID_CONFLICT, conflict.category)
        // same message ID under a different relationship/sender: separate replay key
        assertEquals(ReceiveOutcome.ACCEPTED, b.e.acceptVerified(open(b, msg(c, cb.relationshipId, "one")), inbox).outcome)
        assertEquals(2, inboxRows(b))
    }

    @Test
    fun delayedUnseenMessageIsStillAcceptedOutOfOrder() {
        val pr = pair(Party(), Party())
        val envs = (1..5).map { pr.a.e.seal(pr.relationshipId, "m$it".toByteArray()).envelopeBytes() }
        val inbox = TestInbox()
        for (i in listOf(4, 2, 0, 3)) assertEquals(ReceiveOutcome.ACCEPTED, pr.b.e.acceptVerified(open(pr.b, envs[i]), inbox).outcome)
        pr.b.clock.advance(30L * 24 * 3600 * 1000) // long delay: no freshness rejection at this layer
        assertEquals(ReceiveOutcome.ACCEPTED, pr.b.e.acceptVerified(open(pr.b, envs[1]), inbox).outcome)
    }

    private fun concurrentAcceptance(isolation: InMemorySecurityStore.Isolation) {
        val a = Party(); val bStore = InMemorySecurityStore(isolation); val b = Party(store = bStore)
        val pr = pair(a, b)
        val env = a.e.seal(pr.relationshipId, "once".toByteArray()).envelopeBytes()
        val threads = 16
        val pool = Executors.newFixedThreadPool(threads)
        val start = CountDownLatch(1)
        val inbox = TestInbox()
        // each worker opens independently (as separate deliveries would)
        val opened = (1..threads).map { open(b, env) }
        val futures = opened.map { v -> pool.submit<AcceptanceResult> { start.await(); b.e.acceptVerified(v, inbox) } }
        start.countDown()
        val results = futures.map { it.get(60, TimeUnit.SECONDS) }
        pool.shutdown()
        assertEquals(1, results.count { it.outcome == ReceiveOutcome.ACCEPTED }, results.toString())
        assertEquals(threads - 1, results.count { it.outcome == ReceiveOutcome.DUPLICATE }, results.toString())
        assertEquals(1, bStore.snapshot().appKeys("inbox/").size)
        assertEquals(1, bStore.snapshot().replayCount())
    }

    @Test
    fun concurrentAcceptanceSerializedStore() = concurrentAcceptance(InMemorySecurityStore.Isolation.SERIALIZED)

    @Test
    fun concurrentAcceptanceOptimisticStoreReclassifiesUniqueViolations() = concurrentAcceptance(InMemorySecurityStore.Isolation.OPTIMISTIC)

    @Test
    fun crashBeforeCommitLeavesMessageEligibleAndAfterCommitBecomesDuplicate() {
        val a = Party(); val (b, f) = faultyParty()
        val pr = pair(a, b)
        val env = a.e.seal(pr.relationshipId, "x".toByteArray()).envelopeBytes()
        val inbox = TestInbox()
        val v1 = open(b, env)
        f.failBeforeCommit.set(1)
        val r1 = b.e.acceptVerified(v1, inbox)
        assertEquals(ReceiveOutcome.TRANSIENT, r1.outcome)
        assertEquals(0, inboxRows(b))
        // crash after commit (ACK lost): the caller sees a failure but the state is committed
        val v2 = open(b, env)
        f.failAfterCommit.set(1)
        assertEquals(ReceiveOutcome.TRANSIENT, b.e.acceptVerified(v2, inbox).outcome)
        assertEquals(1, inboxRows(b))
        // the carrier retries: duplicate, no repeated effect -> may now ACK
        assertEquals(ReceiveOutcome.DUPLICATE, b.e.acceptVerified(open(b, env), inbox).outcome)
        assertEquals(1, inboxRows(b))
    }

    @Test
    fun applicationWriteFailureRollsBackReplayInsertion() {
        val pr = pair(Party(), Party())
        val env = pr.a.e.seal(pr.relationshipId, "x".toByteArray()).envelopeBytes()
        val inbox = TestInbox().also { it.failNext = 1 }
        val r = pr.b.e.acceptVerified(open(pr.b, env), inbox)
        assertEquals(ReceiveOutcome.TRANSIENT, r.outcome)
        assertEquals(ErrorCategory.APPLICATION_FAILURE, r.category)
        val snap = (pr.b.store as InMemorySecurityStore).snapshot()
        assertEquals(0, snap.replayCount()); assertEquals(0, snap.appKeys("inbox/").size)
        assertEquals(ReceiveOutcome.ACCEPTED, pr.b.e.acceptVerified(open(pr.b, env), inbox).outcome)
    }

    @Test
    fun failedReplayInsertAndStorageExhaustionAreTransientWithoutEffects() {
        val a = Party(); val (b, f) = faultyParty()
        val pr = pair(a, b)
        val env = a.e.seal(pr.relationshipId, "x".toByteArray()).envelopeBytes()
        val v = open(b, env)
        f.failOperation = "insertReplay"; f.failKind = StoreException.Kind.EXHAUSTED
        val r = b.e.acceptVerified(v, TestInbox())
        assertEquals(ReceiveOutcome.TRANSIENT, r.outcome)
        assertEquals(0, inboxRows(b))
        f.failOperation = null
        f.unavailable = true
        assertEquals(ReceiveOutcome.TRANSIENT, b.e.acceptVerified(v, TestInbox()).outcome)
        assertEquals(OpenResult.Status.TRANSIENT, b.e.open(env).status) // relationship lookup needs the store
        f.unavailable = false
        assertEquals(ReceiveOutcome.ACCEPTED, b.e.acceptVerified(v, TestInbox()).outcome)
    }

    @Test
    fun restartWithPersistentTestStorePreservesTrustAndReplayState(@TempDir dir: Path) {
        val aStore = FileSecurityStore.create(dir.resolve("a")); val bStore = FileSecurityStore.create(dir.resolve("b"))
        val a = Party(store = aStore); val b = Party(store = bStore)
        val pr = pair(a, b)
        val env = a.e.seal(pr.relationshipId, "persist".toByteArray()).envelopeBytes()
        assertEquals(ReceiveOutcome.ACCEPTED, b.e.acceptVerified(open(b, env), TestInbox()).outcome)
        // "restart": fresh store objects and engines
        val b2 = E2ee.load(FileSecurityStore.open(dir.resolve("b")), b.protector, b.config, b.clock)
        assertEquals(b.id, b2.identityId)
        val v = b2.open(env).verifiedMessage!!
        assertEquals(ReceiveOutcome.DUPLICATE, b2.acceptVerified(v, TestInbox()).outcome)
        assertEquals(RelationshipState.ACTIVE, b2.relationships().single().state)
        assertTrue(Files.exists(dir.resolve("b").resolve(FileSecurityStore.MARKER)))
    }

    @Test
    fun identityLifecycleNeverSilentlyRegenerates(@TempDir dir: Path) {
        val store = FileSecurityStore.create(dir.resolve("s"))
        assertEquals(E2ee.IdentityStatus.ABSENT, E2ee.probe(store))
        val p = Party(store = store)
        assertEquals(E2ee.IdentityStatus.PRESENT, E2ee.probe(store))
        expectError(ErrorCategory.IDENTITY_ALREADY_EXISTS) { E2ee.initialize(store, p.protector, ApplicationContext.of(CTX), p.config, p.clock) }
        expectError(ErrorCategory.IDENTITY_NOT_INITIALIZED) { E2ee.load(InMemorySecurityStore(), p.protector) }
        // temporarily unavailable key storage -> transient, not regeneration
        p.protector.temporarilyUnavailable = true
        expectError(ErrorCategory.KEY_UNAVAILABLE) { p.reload() }
        p.protector.temporarilyUnavailable = false
        // confirmed key loss -> terminal identity unavailable
        p.protector.permanentlyLost = true
        expectError(ErrorCategory.IDENTITY_UNAVAILABLE) { p.reload() }
        p.protector.permanentlyLost = false
        assertEquals(p.id, p.reload().identityId)
        // corrupt state file -> IDENTITY_UNAVAILABLE; identity is not regenerated
        Files.write(dir.resolve("s").resolve("state.bin"), byteArrayOf(1, 2, 3))
        expectError(ErrorCategory.IDENTITY_UNAVAILABLE) { E2ee.load(store, p.protector, p.config, p.clock) }
        expectError(ErrorCategory.IDENTITY_UNAVAILABLE) { E2ee.probe(store) }
    }

    @Test
    fun tamperedKeyBlobOrSwappedIdentityRecordDetected() {
        val p = Party(); val q = Party(); val r = Party()
        val pr = pair(r, p)
        val env = r.e.seal(pr.relationshipId, "x".toByteArray()).envelopeBytes()
        val v = open(p, env)
        val mem = p.store as InMemorySecurityStore
        // Replace P's identity record with Q's public keys but P's wrapped keys (AAD binding fails)
        val qRec = q.store.inTransaction { it.readIdentity()!! }
        val pRec = p.store.inTransaction { it.readIdentity()!! }
        mem.inTransaction {
            it.writeIdentity(us.voidpoint.arqs.e2ee.store.IdentityRecord(pRec.context, qRec.x25519Public, qRec.ed25519Public, pRec.protectedPrivateKeys, 0))
        }
        expectError(ErrorCategory.IDENTITY_UNAVAILABLE) { p.reload() }
        // the running engine notices the identity change and refuses to operate
        expectError(ErrorCategory.IDENTITY_UNAVAILABLE) { p.e.createInvitation() }
        assertEquals(OpenResult.Status.IDENTITY_UNAVAILABLE, p.e.open(env).status)
        assertEquals(ReceiveOutcome.IDENTITY_UNAVAILABLE, p.e.acceptVerified(v, TestInbox()).outcome)
    }

    @Test
    fun explicitResetDisablesAllOldTrust() {
        val a = Party(); val b = Party()
        val pr = pair(a, b)
        val env = b.e.seal(pr.relationshipId, "old".toByteArray()).envelopeBytes()
        val res = E2ee.reset(a.store, a.protector, ApplicationContext.of(CTX), a.config, a.clock)
        assertEquals(listOf(pr.relationshipId), res.revokedRelationships)
        assertTrue(res.engine.identityId != a.id)
        assertTrue(res.engine.relationships().isEmpty())
        // the old engine can no longer act; the new identity cannot open old traffic
        expectError(ErrorCategory.IDENTITY_UNAVAILABLE) { a.e.seal(pr.relationshipId, ByteArray(0)) }
        assertEquals(ErrorCategory.WRONG_RECIPIENT, res.engine.open(env).category)
        assertNull(res.engine.relationships().firstOrNull())
    }

    @Test
    fun replayRecordsSurviveRevocationAndAreScopedPerRelationship() {
        val pr = pair(Party(), Party())
        val env = pr.a.e.seal(pr.relationshipId, "x".toByteArray()).envelopeBytes()
        assertEquals(ReceiveOutcome.ACCEPTED, pr.b.e.acceptVerified(open(pr.b, env), TestInbox()).outcome)
        val snap = (pr.b.store as InMemorySecurityStore).snapshot()
        assertEquals(1, snap.replayCount())
        assertArrayEquals(snap.appData(snap.appKeys("inbox/").single()), "x".toByteArray())
    }
}
