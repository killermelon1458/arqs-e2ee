package us.voidpoint.arqs.e2ee

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import us.voidpoint.arqs.e2ee.store.DeferralRecord
import us.voidpoint.arqs.e2ee.testing.FaultInjectingSecurityStore
import us.voidpoint.arqs.e2ee.testing.InMemorySecurityStore
import us.voidpoint.arqs.e2ee.testing.TestClock
import us.voidpoint.arqs.e2ee.testing.TestInbox

/**
 * §8.2 rule 7 (Draft Revision 5, KR4-02 / PR4-07): the deferral clock. An entry's residence ends when
 * same-domain monotonic time shows its original holding period has elapsed, or when a usable wall
 * clock reaches its deadline; an unusable wall clock is ignored; monotonic readings are never compared
 * across domains (restarts); with neither kind of evidence the entry is discarded at once.
 */
class DeferralClockTest {
    private val r = E2eeConfig.defaults().maxDeferralMillis

    /** An early message in custody, tied to an invitation that has since been CONSUMED (rule 2). */
    private class Custody(val a: Party, val b: Party, val env: ByteArray) {
        val d: DeferredEnvelopes get() = a.e.deferredEnvelopes()
        val clock: TestClock get() = a.clock
    }

    private fun custody(clock: TestClock = TestClock(), store: us.voidpoint.arqs.e2ee.store.SecurityStore = InMemorySecurityStore(),
                        complete: Boolean = true, config: E2eeConfig = E2eeConfig.defaults()): Custody {
        val a = Party(clock, store, config = config); val b = Party()
        val inv = a.e.createInvitation()
        val acc = b.e.acceptInvitation(b.e.inspect(inv.text()) as InspectedInvitation, PairingApproval.of(a.id))
        val env = b.e.seal(acc.relationshipId, "early".toByteArray()).envelopeBytes()
        assertEquals(DeferredEnvelopes.Decision.STORED, a.e.deferredEnvelopes().offer(env, a.e.open(env)))
        if (complete) a.e.completePairing(a.e.inspect(acc.responseText()) as InspectedResponse, PairingApproval.of(b.id))
        return Custody(a, b, env)
    }

    private fun Custody.acceptedOnReprocess() {
        val out = d.reprocess(TestInbox())
        assertEquals(ReceiveOutcome.ACCEPTED, out.single().outcome)
        assertEquals(0, d.quotaUsage())
    }

    private fun Custody.ended() {
        assertEquals(0, d.entries().size)
        assertTrue(d.reprocess(TestInbox()).isEmpty(), "an ended entry is never re-opened")
        assertEquals(0, d.quotaUsage())
    }

    @Test
    fun anchorIsRecordedAtFirstReceipt() {
        val c = custody()
        val rec = c.a.store.inTransaction { it.listDeferrals().single() }
        assertEquals("test-boot-1", rec.monotonicDomain)
        assertEquals(1_000_000_000L, rec.monotonicReceiptNanos)
        assertEquals(rec.firstReceiptMillis + r, rec.deadlineMillis)
    }

    @Test
    fun reliableForwardJumpEndsAtWallDeadline() {
        val c = custody()
        c.clock.wall += r - 1 // forward jump; monotonic time unchanged
        assertEquals(1, c.d.entries().size)
        c.clock.wall += 1
        c.ended() // either reliable clock indicating the end is sufficient
    }

    /** PR4-07: a forward jump the platform reports as unreliable no longer drops the entry. */
    @Test
    fun unreliableForwardJumpIsIgnoredAndMonotonicTimeGoverns() {
        val c = custody()
        c.clock.reliable = false
        c.clock.wall += 10 * r
        c.clock.monoNanos += (r - 1) * 1_000_000
        assertEquals(1, c.d.entries().size)
        c.acceptedOnReprocess() // the early message is not lost
    }

    @Test
    fun unreliableClockStillEndsByMonotonicEvidence() {
        val c = custody()
        c.clock.reliable = false
        c.clock.monoNanos += r * 1_000_000
        c.ended()
    }

    /** KR4-02: a wall clock wrong-ahead at receipt, then corrected, no longer keeps the entry beyond R. */
    @Test
    fun backwardCorrectionEndsByMonotonicTime() {
        val clock = TestClock()
        clock.wall += 365L * 24 * 3600 * 1000 // wrong-ahead, not flagged
        val c = custody(clock)
        clock.wall -= 365L * 24 * 3600 * 1000 // corrected: below the first receipt and the high-water mark
        expectError(ErrorCategory.CLOCK_UNRELIABLE) { c.a.e.createInvitation() }
        clock.monoNanos += (r - 1) * 1_000_000
        assertEquals(1, c.d.entries().size) // the unusable wall deadline is ignored, not applied
        clock.monoNanos += 1_000_000
        c.ended()
    }

    @Test
    fun correctedClockAfterAcknowledgmentStillUsesMonotonicTimeBelowFirstReceipt() {
        val clock = TestClock()
        clock.wall += 30L * 24 * 3600 * 1000
        val c = custody(clock)
        clock.wall -= 30L * 24 * 3600 * 1000
        c.a.e.acknowledgeClockCorrection() // new epoch: the wall clock is usable again, but below first receipt
        clock.monoNanos += (r / 2) * 1_000_000
        assertEquals(1, c.d.entries().size)
        clock.monoNanos += (r / 2) * 1_000_000
        c.ended()
    }

    @Test
    fun restartWithReliableWallClockUsesWallDeadline() {
        val c = custody()
        c.clock.advance(r / 2)
        c.clock.domain = "test-boot-2"; c.clock.monoNanos = 5 // reboot: the old anchor is not comparable
        c.a.reload()
        c.clock.advance(r / 2 - 1)
        assertEquals(1, c.d.entries().size)
        c.clock.advance(1)
        c.ended()
    }

    @Test
    fun restartWithReliableWallClockKeepsEntryForReprocess() {
        val c = custody()
        c.clock.domain = "test-boot-2"; c.clock.monoNanos = 5
        c.a.reload()
        c.clock.advance(r / 2)
        c.acceptedOnReprocess()
    }

    /** Restart + unusable wall clock: no evidence of the remaining lifetime, so the entry is discarded. */
    @Test
    fun restartWithUnreliableWallClockDiscards() {
        val c = custody()
        c.clock.domain = "test-boot-2"; c.clock.monoNanos = 5
        c.a.reload()
        c.clock.reliable = false
        c.ended()
    }

    @Test
    fun restartWithWallClockBelowFirstReceiptDiscards() {
        val c = custody()
        c.clock.domain = null // no monotonic clock after restart
        c.a.reload()
        c.clock.wall -= 60_000
        c.ended()
    }

    @Test
    fun entryWithoutAnchorEndsWhenWallClockIsUnusable() {
        val c = custody()
        c.a.store.inTransaction { t ->
            val x = t.listDeferrals().single()
            t.writeDeferral(DeferralRecord(x.digest, x.ciphertext, x.sizeBytes, x.firstReceiptMillis, x.deadlineMillis,
                x.eligibleInvitationIds, false)) // as migrated from a store without anchors
            assertNull(t.listDeferrals().single().monotonicDomain)
        }
        assertEquals(1, c.d.entries().size) // usable wall clock: governed by the wall deadline
        c.clock.reliable = false
        c.ended()
    }

    @Test
    fun duplicateDeliveriesDoNotExtendTheHoldingPeriod() {
        val r = 3_600_000L // shorter than the 24 h invitation lifetime, so the invitation stays PENDING
        val c = custody(complete = false, config = E2eeConfig.builder().maxDeferralMillis(r).build())
        val first = c.a.store.inTransaction { it.listDeferrals().single() }
        c.clock.advance(r / 2)
        assertEquals(DeferredEnvelopes.Decision.ALREADY_STORED, c.d.offer(c.env, c.a.e.open(c.env)))
        val again = c.a.store.inTransaction { it.listDeferrals().single() }
        assertEquals(first.firstReceiptMillis, again.firstReceiptMillis)
        assertEquals(first.deadlineMillis, again.deadlineMillis)
        assertEquals(first.monotonicReceiptNanos, again.monotonicReceiptNanos)
        c.a.e.createInvitation() // an unrelated later invitation does not extend it either
        c.clock.advance(r / 2)
        assertEquals(0, c.d.entries().size)
        // the marker stays while the original invitation is pending: no new period, no reactivation
        assertEquals(OpenResult.Status.PERMANENT_REJECT, c.a.e.open(c.env).status)
    }

    @Test
    fun temporaryProcessingFailureKeepsCustodyUntilOriginalPeriodEnds() {
        val fs = FaultInjectingSecurityStore(InMemorySecurityStore())
        val c = custody(store = fs)
        val failing = AcceptanceHandler { _, _ -> throw IllegalStateException("inbox temporarily unavailable") }
        c.clock.reliable = false // and the wall clock is meanwhile reported unreliable
        c.clock.monoNanos += (r / 2) * 1_000_000
        assertEquals(ReceiveOutcome.TRANSIENT, c.d.reprocess(failing).single().outcome)
        fs.failOperation = "readRelationship"
        assertEquals(ReceiveOutcome.TRANSIENT, c.d.reprocess(TestInbox()).single().outcome)
        fs.failOperation = null
        assertEquals(1, c.d.entries().size)
        c.clock.monoNanos += (r / 2) * 1_000_000 // retries never extend the original period
        c.ended()
    }

    /** Entries still tied to a PENDING invitation keep ending on clock uncertainty (§8.2). */
    @Test
    fun pendingDependentEntryStillEndsOnClockUncertainty() {
        val c = custody(complete = false)
        c.clock.reliable = false
        assertEquals(0, c.d.entries().size)
    }
}
