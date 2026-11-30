package us.voidpoint.arqs.e2ee.review

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource
import us.voidpoint.arqs.e2ee.DeferredEnvelopes
import us.voidpoint.arqs.e2ee.E2eeClock
import us.voidpoint.arqs.e2ee.E2eeConfig
import us.voidpoint.arqs.e2ee.E2eeException
import us.voidpoint.arqs.e2ee.ErrorCategory
import us.voidpoint.arqs.e2ee.InspectedInvitation
import us.voidpoint.arqs.e2ee.InspectedResponse
import us.voidpoint.arqs.e2ee.OpenResult
import us.voidpoint.arqs.e2ee.PairingApproval
import us.voidpoint.arqs.e2ee.Party
import us.voidpoint.arqs.e2ee.ReceiveOutcome
import us.voidpoint.arqs.e2ee.pair
import us.voidpoint.arqs.e2ee.store.RelationshipState
import us.voidpoint.arqs.e2ee.store.SecurityStore
import us.voidpoint.arqs.e2ee.testing.FileSecurityStore
import us.voidpoint.arqs.e2ee.testing.InMemorySecurityStore
import us.voidpoint.arqs.e2ee.testing.TestInbox
import java.nio.file.Path
import java.util.Collections
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Real-thread concurrency tests (review KR-R1/R2 and the cross-implementation clock-sampling item)
 * on EVERY test store mode: SERIALIZED (single writer, SecurityStore option (a)), OPTIMISTIC
 * (snapshot isolation + first-committer-wins, option (b)) and the persistent FileSecurityStore.
 */
class StoreConcurrencyTest {
    enum class Mode { SERIALIZED, OPTIMISTIC, FILE }

    @TempDir lateinit var tmp: Path
    private val dirs = AtomicInteger()

    private fun store(mode: Mode): SecurityStore = when (mode) {
        Mode.SERIALIZED -> InMemorySecurityStore(InMemorySecurityStore.Isolation.SERIALIZED)
        Mode.OPTIMISTIC -> InMemorySecurityStore(InMemorySecurityStore.Isolation.OPTIMISTIC)
        Mode.FILE -> FileSecurityStore.create(tmp.resolve("s" + dirs.incrementAndGet()))
    }

    /** Runs [tasks] on separate threads released together; returns results or the E2eeException category. */
    private fun <T> race(tasks: List<() -> T>): List<Any?> {
        val pool = Executors.newFixedThreadPool(tasks.size)
        val start = CountDownLatch(1)
        try {
            val fs = tasks.map { t ->
                pool.submit(Callable<Any?> {
                    start.await()
                    try { t() } catch (e: E2eeException) { e.category }
                })
            }
            start.countDown()
            return fs.map { it.get(60, TimeUnit.SECONDS) }
        } finally {
            pool.shutdownNow()
        }
    }

    @ParameterizedTest
    @EnumSource(Mode::class)
    fun concurrentCompletionsOfOneInvitationYieldOneRelationship(mode: Mode) {
        val a = Party(store = store(mode))
        val inv = a.e.createInvitation()
        val responses = (1..6).map {
            val x = Party()
            val ii = x.e.inspect(inv.text()) as InspectedInvitation
            a.e.inspect(x.e.acceptInvitation(ii, PairingApproval.of(ii.peerIdentityId)).responseText()) as InspectedResponse
        }
        val results = race(responses.map { r -> { a.e.completePairing(r, PairingApproval.of(r.peerIdentityId)) } })
        assertEquals(1, results.count { it !is ErrorCategory }, results.toString())
        assertTrue(results.filterIsInstance<ErrorCategory>().all { it == ErrorCategory.PAIRING_ALREADY_USED }, results.toString())
        assertEquals(1, a.e.relationships().count { it.state == RelationshipState.ACTIVE })
    }

    @ParameterizedTest
    @EnumSource(Mode::class)
    fun concurrentAcceptsOfInvitationsFromOnePeerYieldOneActiveRelationship(mode: Mode) {
        val a = Party()
        val b = Party(store = store(mode))
        val invs = (1..6).map { b.e.inspect(a.e.createInvitation().text()) as InspectedInvitation }
        val results = race(invs.map { i -> { b.e.acceptInvitation(i, PairingApproval.of(i.peerIdentityId)) } })
        assertEquals(1, results.count { it !is ErrorCategory }, results.toString())
        assertTrue(results.filterIsInstance<ErrorCategory>().all { it == ErrorCategory.PAIRING_CONFLICT }, results.toString())
        assertEquals(1, b.e.relationships().count { it.state == RelationshipState.ACTIVE })
    }

    @ParameterizedTest
    @EnumSource(Mode::class)
    fun acceptanceRacingRevocationNeverAcceptsAfterRevocationCommitted(mode: Mode) {
        val a = Party()
        val b = Party(store = store(mode))
        val p = pair(a, b)
        val n = if (mode == Mode.FILE) 12 else 40
        val vms = (1..n).map { b.e.open(a.e.seal(p.relationshipId, byteArrayOf(it.toByte())).envelopeBytes()).verifiedMessage!! }
        val revoked = AtomicBoolean(false)
        val lateAccepted = AtomicInteger()
        val inbox = TestInbox()
        val tasks: List<() -> Any?> = vms.mapIndexed { i, vm ->
            if (i == n / 2) {
                { b.e.revokeRelationship(p.relationshipId).also { revoked.set(true) } }
            } else {
                {
                    val startedAfterRevocation = revoked.get()
                    val r = b.e.acceptVerified(vm, inbox)
                    if (startedAfterRevocation && r.outcome == ReceiveOutcome.ACCEPTED) lateAccepted.incrementAndGet()
                    r
                }
            }
        }
        val results = race(tasks)
        val acceptances = results.filterIsInstance<us.voidpoint.arqs.e2ee.AcceptanceResult>()
        assertTrue(acceptances.all {
            it.outcome == ReceiveOutcome.ACCEPTED || (it.outcome == ReceiveOutcome.PERMANENT_REJECT && it.category == ErrorCategory.PEER_REVOKED)
        }, acceptances.toString())
        assertEquals(0, lateAccepted.get(), "an acceptance started after the revocation committed was accepted")
        assertEquals(acceptances.count { it.outcome == ReceiveOutcome.ACCEPTED }.toLong(), b.store.inTransaction { it.countReplays() })
        assertEquals(RelationshipState.REVOKED, b.e.relationships().single().state)
    }

    @ParameterizedTest
    @EnumSource(Mode::class)
    fun concurrentAcceptanceOfOneMessageIsAcceptedOnce(mode: Mode) {
        val a = Party()
        val b = Party(store = store(mode))
        val p = pair(a, b)
        val env = a.e.seal(p.relationshipId, "once".toByteArray()).envelopeBytes()
        val inbox = TestInbox()
        val results = race((1..6).map { { b.e.acceptVerified(b.e.open(env).verifiedMessage!!, inbox).outcome } })
        assertEquals(1, results.count { it == ReceiveOutcome.ACCEPTED }, results.toString())
        assertEquals(5, results.count { it == ReceiveOutcome.DUPLICATE }, results.toString())
        assertEquals(1L, b.store.inTransaction { it.countReplays() })
    }

    @ParameterizedTest
    @EnumSource(Mode::class)
    fun concurrentDeferralOffersRespectQuota(mode: Mode) {
        val a = Party(store = store(mode), config = E2eeConfig.builder().maxDeferredEntries(3).build())
        val b = Party()
        val ii = b.e.inspect(a.e.createInvitation().text()) as InspectedInvitation
        val acc = b.e.acceptInvitation(ii, PairingApproval.of(ii.peerIdentityId))
        val envs = (1..8).map { b.e.seal(acc.relationshipId, byteArrayOf(it.toByte())).envelopeBytes() }
        val opened = envs.map { a.e.open(it) }
        assertTrue(opened.all { it.status == OpenResult.Status.PAIRING_DEFERRED })
        val d = a.e.deferredEnvelopes()
        val results = race(envs.indices.map { i -> { d.offer(envs[i], opened[i]) } })
        assertEquals(3, results.count { it == DeferredEnvelopes.Decision.STORED }, results.toString())
        assertTrue(results.all { it == DeferredEnvelopes.Decision.STORED || it == DeferredEnvelopes.Decision.REJECTED_QUOTA }, results.toString())
        assertEquals(3, d.quotaUsage())
    }

    /**
     * Clock sampling (cross-implementation item from the Python review): with the REAL system clock,
     * invitation operations and unauthenticated receive/deferral traffic running concurrently must
     * never produce a false rollback detection. Every clock gate samples time inside the transaction
     * that compares and persists the mark, and the receive path never advances it.
     */
    @ParameterizedTest
    @EnumSource(Mode::class)
    fun concurrentInvitationAndReceiveTrafficWithRealClockNeverReportsRollback(mode: Mode) {
        val cfg = E2eeConfig.builder().maxPendingInvitations(100_000).build()
        val st = store(mode)
        val e = us.voidpoint.arqs.e2ee.E2ee.initialize(st, us.voidpoint.arqs.e2ee.testing.InsecureTestKeyProtector(),
            us.voidpoint.arqs.e2ee.ApplicationContext.of(us.voidpoint.arqs.e2ee.CTX), cfg, E2eeClock.system())
        val b = Party()
        val ii = b.e.inspect(e.createInvitation().text()) as InspectedInvitation
        val acc = b.e.acceptInvitation(ii, PairingApproval.of(ii.peerIdentityId))
        val early = b.e.seal(acc.relationshipId, "early".toByteArray()).envelopeBytes()
        val iterations = if (mode == Mode.FILE) 8 else 40
        val failures = Collections.synchronizedList(ArrayList<String>())
        val tasks = (0 until 8).map { k ->
            {
                repeat(iterations) {
                    try {
                        when (k % 4) {
                            0 -> e.createInvitation()
                            1 -> {
                                val r = e.open(early)
                                if (r.status != OpenResult.Status.PAIRING_DEFERRED) failures += "open: $r"
                                else e.deferredEnvelopes().offer(early, r)
                            }
                            2 -> e.deferredEnvelopes().sweep()
                            else -> e.listInvitations()
                        }
                    } catch (x: E2eeException) {
                        failures += "k=$k ${x.category}: ${x.message} ${x.cause?.message}"
                    }
                }
            }
        }
        race(tasks)
        assertEquals(emptyList<String>(), failures)
        val c = st.inTransaction { it.readClock()!! }
        assertFalse(c.awaitingAcknowledgment, "false rollback detection")
        assertTrue(c.highWaterMillis <= System.currentTimeMillis())
        e.createInvitation()
    }
}
