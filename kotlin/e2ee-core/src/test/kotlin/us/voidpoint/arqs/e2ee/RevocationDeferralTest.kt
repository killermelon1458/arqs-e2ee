package us.voidpoint.arqs.e2ee

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import us.voidpoint.arqs.e2ee.internal.Wire
import us.voidpoint.arqs.e2ee.store.InvitationState
import us.voidpoint.arqs.e2ee.testing.InMemorySecurityStore
import us.voidpoint.arqs.e2ee.testing.TestClock
import us.voidpoint.arqs.e2ee.testing.TestInbox

class RevocationDeferralTest {

    @Test
    fun pendingVerifiedObjectAfterRevokeIsNotAccepted() {
        val pr = pair(Party(), Party())
        val env = pr.a.e.seal(pr.relationshipId, "x".toByteArray()).envelopeBytes()
        val v = pr.b.e.open(env).verifiedMessage!!
        pr.b.e.revokeRelationship(pr.relationshipId)
        val r = pr.b.e.acceptVerified(v, TestInbox())
        assertEquals(ReceiveOutcome.PERMANENT_REJECT, r.outcome)
        assertEquals(ErrorCategory.PEER_REVOKED, r.category)
        assertEquals(ErrorCategory.PEER_REVOKED, pr.b.e.open(env).category)
        expectError(ErrorCategory.PEER_REVOKED) { pr.b.e.seal(pr.relationshipId, ByteArray(0)) }
        assertEquals(0, (pr.b.store as InMemorySecurityStore).snapshot().appKeys("inbox/").size)
    }

    @Test
    fun duplicateOfAcceptedMessageAfterRevocationIsRejectedNotDuplicate() {
        val pr = pair(Party(), Party())
        val env = pr.a.e.seal(pr.relationshipId, "x".toByteArray()).envelopeBytes()
        assertEquals(ReceiveOutcome.ACCEPTED, pr.b.e.acceptVerified(pr.b.e.open(env).verifiedMessage!!, TestInbox()).outcome)
        val v = pr.b.e.open(env).verifiedMessage!!
        pr.b.e.revokeRelationship(pr.relationshipId)
        assertEquals(ReceiveOutcome.PERMANENT_REJECT, pr.b.e.acceptVerified(v, TestInbox()).outcome)
    }

    @Test
    fun oldMessagesAfterRePairingAndNoReactivationOnArtifactRetry() {
        val a = Party(); val b = Party()
        val inv = a.e.createInvitation()
        val ii = b.e.inspect(inv.text()) as InspectedInvitation
        val acc = b.e.acceptInvitation(ii, PairingApproval.of(a.id))
        val ir = a.e.inspect(acc.responseText()) as InspectedResponse
        a.e.completePairing(ir, PairingApproval.of(b.id))
        val old = a.e.seal(acc.relationshipId, "old".toByteArray()).envelopeBytes()
        b.e.revokeRelationship(acc.relationshipId); a.e.revokeRelationship(acc.relationshipId)
        // artifact retries never reactivate the tombstones
        expectError(ErrorCategory.PAIRING_ALREADY_USED) { b.e.acceptInvitation(ii, PairingApproval.of(a.id)) }
        expectError(ErrorCategory.PEER_REVOKED) { a.e.completePairing(ir, PairingApproval.of(b.id)) }
        // fresh pairing gives a distinct relationship; old traffic stays rejected
        val pr2 = pair(a, b)
        assertTrue(pr2.relationshipId != acc.relationshipId)
        assertEquals(ErrorCategory.PEER_REVOKED, b.e.open(old).category)
        val fresh = a.e.seal(pr2.relationshipId, "new".toByteArray()).envelopeBytes()
        assertEquals(ReceiveOutcome.ACCEPTED, b.e.acceptVerified(b.e.open(fresh).verifiedMessage!!, TestInbox()).outcome)
    }

    @Test
    fun concurrentRevocationAndAcceptance() {
        repeat(20) {
            val pr = pair(Party(), Party())
            val v = pr.b.e.open(pr.a.e.seal(pr.relationshipId, "x".toByteArray()).envelopeBytes()).verifiedMessage!!
            val t = Thread { pr.b.e.revokeRelationship(pr.relationshipId) }
            t.start()
            val r = pr.b.e.acceptVerified(v, TestInbox())
            t.join()
            val rows = (pr.b.store as InMemorySecurityStore).snapshot().appKeys("inbox/").size
            if (r.outcome == ReceiveOutcome.ACCEPTED) assertEquals(1, rows) else {
                assertEquals(ErrorCategory.PEER_REVOKED, r.category); assertEquals(0, rows)
            }
            // after revocation committed, no acceptance is possible
            assertEquals(ReceiveOutcome.PERMANENT_REJECT, pr.b.e.acceptVerified(v, TestInbox()).outcome)
        }
    }

    /** B accepted A's invitation and sends before A completes: A has only a PENDING invitation. */
    private class Early(val a: Party, val b: Party, val inv: CreatedInvitation, val acc: AcceptedInvitation, val env: ByteArray)

    private fun early(aClock: TestClock = TestClock(), cfg: E2eeConfig = E2eeConfig.defaults()): Early {
        val a = Party(aClock, config = cfg); val b = Party()
        val inv = a.e.createInvitation()
        val acc = b.e.acceptInvitation(b.e.inspect(inv.text()) as InspectedInvitation, PairingApproval.of(a.id))
        val env = b.e.seal(acc.relationshipId, "early".toByteArray()).envelopeBytes()
        return Early(a, b, inv, acc, env)
    }

    @Test
    fun unknownRelationshipWithPendingInvitationIsDeferredThenAcceptedAfterPairing() {
        val x = early()
        val r = x.a.e.open(x.env)
        assertEquals(OpenResult.Status.PAIRING_DEFERRED, r.status)
        assertEquals(ReceiveOutcome.PAIRING_DEFERRED, r.outcome)
        assertEquals(listOf(x.inv.invitationId), r.eligibleInvitations)
        val d = x.a.e.deferredEnvelopes()
        assertEquals(DeferredEnvelopes.Decision.STORED, d.offer(x.env, r))
        assertEquals(DeferredEnvelopes.Decision.ALREADY_STORED, d.offer(x.env, x.a.e.open(x.env)))
        assertEquals(1, d.entries().size)
        // pairing completes; reprocess from the start before dropping entries for the consumed invitation
        val ir = x.a.e.inspect(x.acc.responseText()) as InspectedResponse
        x.a.e.completePairing(ir, PairingApproval.of(x.b.id))
        assertEquals(1, d.entries().size) // still awaiting reprocess
        val inbox = TestInbox()
        val out = d.reprocess(inbox)
        assertEquals(ReceiveOutcome.ACCEPTED, out.single().outcome)
        assertEquals(0, d.entries().size); assertEquals(0, d.quotaUsage())
        assertEquals(1, inbox.invocations.get())
    }

    @Test
    fun unknownSenderStaysUnverifiedAndIsRejectedOnceInvitationsEnd() {
        val x = early()
        val mallory = Party()
        // Mallory, who saw the public invitation, sends a validly encrypted message for an unknown relationship
        val inner = Wire.encodeMessagePayload(CTX, ByteArray(32) { 1 }, mallory.id.raw(), x.a.id.raw(), ByteArray(16), "spoof".toByteArray())
        val spoof = encryptTo(x.a.e.publicIdentity, mallory.signInner(inner))
        val r = x.a.e.open(spoof)
        assertEquals(OpenResult.Status.PAIRING_DEFERRED, r.status) // unverified: no trust, no plaintext
        val d = x.a.e.deferredEnvelopes()
        d.offer(spoof, r)
        x.a.e.completePairing(x.a.e.inspect(x.acc.responseText()) as InspectedResponse, PairingApproval.of(x.b.id))
        val out = d.reprocess(TestInbox())
        assertEquals(ReceiveOutcome.PERMANENT_REJECT, out.single().outcome)
        assertEquals(ErrorCategory.UNKNOWN_PEER, out.single().category)
        assertEquals(0, d.entries().size)
        // no pending invitation any more -> plain permanent reject
        assertEquals(OpenResult.Status.PERMANENT_REJECT, x.a.e.open(spoof).status)
    }

    private fun spoofFor(x: Early): ByteArray {
        val mallory = Party()
        val inner = Wire.encodeMessagePayload(CTX, ByteArray(32) { 1 }, mallory.id.raw(), x.a.id.raw(), ByteArray(16), "spoof".toByteArray())
        return encryptTo(x.a.e.publicIdentity, mallory.signInner(inner))
    }

    /** PY-F08 case 3 (Rev 4 §8.2): an unrelated later invitation never keeps an entry alive. */
    @Test
    fun stillUnverifiableAfterReprocessIsRejectedDespiteUnrelatedPendingInvitation() {
        val x = early()
        val spoof = spoofFor(x)
        val d = x.a.e.deferredEnvelopes()
        assertEquals(DeferredEnvelopes.Decision.STORED, d.offer(spoof, x.a.e.open(spoof)))
        val unrelated = x.a.e.createInvitation() // created after first receipt: not associated with the entry
        x.a.e.completePairing(x.a.e.inspect(x.acc.responseText()) as InspectedResponse, PairingApproval.of(x.b.id))
        val out = d.reprocess(TestInbox())
        assertEquals(ReceiveOutcome.PERMANENT_REJECT, out.single().outcome) // Rev 3 Kotlin kept it to the deadline
        assertEquals(ErrorCategory.UNKNOWN_PEER, out.single().category)
        assertEquals(0, d.entries().size)
        // Its own invitation set has ended, so the marker is gone; a re-send is a new bounded deferral
        // opportunity tied only to the later invitation (§8.2), not a continuation of the old entry.
        assertEquals(DeferredEnvelopes.Decision.STORED, d.offer(spoof, x.a.e.open(spoof)))
        assertEquals(listOf(unrelated.invitationId), d.entries().single().eligibleInvitations)
    }

    /**
     * Approved Rev 4 behaviour (§8.2 rule 6): previously rejected ciphertext received anew during a later
     * PENDING invitation starts a new deferral period with its own deadline; retries never extend that
     * deadline, and quotas still apply.
     */
    @Test
    fun newReceiptAfterRejectionIsNewPeriodBoundedByQuota() {
        val clock = TestClock()
        val x = early(clock, E2eeConfig.builder().maxDeferredEntries(1).build())
        val spoof = spoofFor(x)
        val d = x.a.e.deferredEnvelopes()
        d.offer(spoof, x.a.e.open(spoof))
        val firstDeadline = d.entries().single().deadlineMillis
        x.a.e.createInvitation()
        x.a.e.completePairing(x.a.e.inspect(x.acc.responseText()) as InspectedResponse, PairingApproval.of(x.b.id))
        assertEquals(ReceiveOutcome.PERMANENT_REJECT, d.reprocess(TestInbox()).single().outcome)
        assertEquals(0, d.quotaUsage())
        clock.advance(5_000)
        assertEquals(DeferredEnvelopes.Decision.STORED, d.offer(spoof, x.a.e.open(spoof)))
        val newDeadline = d.entries().single().deadlineMillis
        assertEquals(clock.wall + x.a.config.maxDeferralMillis, newDeadline)
        assertTrue(newDeadline > firstDeadline)
        clock.advance(5_000)
        assertEquals(DeferredEnvelopes.Decision.ALREADY_STORED, d.offer(spoof, x.a.e.open(spoof)))
        assertEquals(newDeadline, d.entries().single().deadlineMillis)
        val other = spoofFor(x)
        // deferral capacity is a §8.2.1 check: open() already rejects, and offer() refuses to store
        val r = x.a.e.open(other)
        assertEquals(OpenResult.Status.PERMANENT_REJECT, r.status)
        assertEquals(DeferredEnvelopes.Decision.NOT_DEFERRABLE, d.offer(other, r))
    }

    /** Runs [hook] once, just before the [n]-th transaction after [arm]; used to interleave operations. */
    private class InterleavingStore(val inner: us.voidpoint.arqs.e2ee.store.SecurityStore) : us.voidpoint.arqs.e2ee.store.SecurityStore {
        private var countdown = -1
        private var hook: (() -> Unit)? = null
        fun arm(n: Int, h: () -> Unit) { countdown = n; hook = h }
        override fun <T> inTransaction(body: us.voidpoint.arqs.e2ee.store.TransactionBody<T>): T {
            if (countdown > 0 && --countdown == 0) { val h = hook!!; hook = null; h() }
            return inner.inTransaction(body)
        }
    }

    /**
     * PR4-08: pairing completion committing between reprocess's open() (which still sees an unknown
     * relationship) and its rule-5 decision must not turn the legitimate early message into a
     * terminal marker; the stale classification is re-opened and the message accepted (§8.2 rule 2).
     */
    @Test
    fun pairingCompletedDuringReprocessDoesNotLoseEarlyMessage() {
        val st = InterleavingStore(InMemorySecurityStore())
        val a = Party(store = st); val b = Party()
        val inv = a.e.createInvitation()
        val acc = b.e.acceptInvitation(b.e.inspect(inv.text()) as InspectedInvitation, PairingApproval.of(a.id))
        val env = b.e.seal(acc.relationshipId, "early".toByteArray()).envelopeBytes()
        val d = a.e.deferredEnvelopes()
        assertEquals(DeferredEnvelopes.Decision.STORED, d.offer(env, a.e.open(env)))
        // reprocess: tx1 = snapshot, tx2 = open()'s lookup; complete pairing just before tx3 (the decision)
        st.arm(3) { a.e.completePairing(a.e.inspect(acc.responseText()) as InspectedResponse, PairingApproval.of(b.id)) }
        val out = d.reprocess(TestInbox())
        assertEquals(ReceiveOutcome.ACCEPTED, out.single().outcome, out.toString())
        assertEquals(0, d.quotaUsage())
    }

    /** An entry whose own other invitation is still pending stays, with its original deadline. */
    @Test
    fun stillUnverifiableEntryKeptWhileOwnInvitationPendingWithOriginalDeadline() {
        val clock = TestClock()
        val x = early(clock)
        val other = x.a.e.createInvitation() // pending at first receipt: associated with the entry
        val spoof = spoofFor(x)
        val d = x.a.e.deferredEnvelopes()
        d.offer(spoof, x.a.e.open(spoof))
        val deadline = d.entries().single().deadlineMillis
        assertEquals(setOf(x.inv.invitationId, other.invitationId), d.entries().single().eligibleInvitations.toSet())
        clock.advance(1000)
        assertEquals(DeferredEnvelopes.Decision.ALREADY_STORED, d.offer(spoof, x.a.e.open(spoof))) // retry
        x.a.e.completePairing(x.a.e.inspect(x.acc.responseText()) as InspectedResponse, PairingApproval.of(x.b.id))
        assertEquals(ReceiveOutcome.PAIRING_DEFERRED, d.reprocess(TestInbox()).single().outcome)
        assertEquals(deadline, d.entries().single().deadlineMillis) // never extended by retries
        x.a.e.cancelInvitation(other.invitationId)
        assertEquals(ReceiveOutcome.PERMANENT_REJECT, d.reprocess(TestInbox()).single().outcome)
        assertEquals(0, d.entries().size)
    }

    /** Rev 4 §8.2 rule 2: a clock rollback does not discard ciphertext awaiting reprocess. */
    @Test
    fun clockRollbackKeepsEntriesAwaitingReprocess() {
        val clock = TestClock()
        val x = early(clock)
        clock.advance(10_000)
        val d = x.a.e.deferredEnvelopes()
        assertEquals(DeferredEnvelopes.Decision.STORED, d.offer(x.env, x.a.e.open(x.env)))
        x.a.e.completePairing(x.a.e.inspect(x.acc.responseText()) as InspectedResponse, PairingApproval.of(x.b.id))
        clock.wall -= 10_000 // wall-clock rollback below the high-water mark
        expectError(ErrorCategory.CLOCK_UNRELIABLE) { x.a.e.createInvitation() }
        assertEquals(ReceiveOutcome.ACCEPTED, d.reprocess(TestInbox()).single().outcome)
    }

    @Test
    fun deferralExpiryQuotaAndTerminalMarkers() {
        val clock = TestClock()
        val cfg = E2eeConfig.builder().maxDeferredEntries(2).maxDeferralMillis(1000).build()
        val x = early(clock, cfg)
        val d = x.a.e.deferredEnvelopes()
        val r1 = x.a.e.open(x.env)
        assertEquals(DeferredEnvelopes.Decision.STORED, d.offer(x.env, r1))
        val e2 = x.b.e.seal(x.acc.relationshipId, "two".toByteArray()).envelopeBytes()
        val e3 = x.b.e.seal(x.acc.relationshipId, "three".toByteArray()).envelopeBytes()
        val r3early = x.a.e.open(e3) // genuine PAIRING_DEFERRED for e3 while capacity remains
        assertEquals(OpenResult.Status.PAIRING_DEFERRED, r3early.status)
        assertEquals(DeferredEnvelopes.Decision.STORED, d.offer(e2, x.a.e.open(e2)))
        // Rev 3: bounded capacity is part of the pre-deferral check, so open() itself rejects ...
        val full = x.a.e.open(e3)
        assertEquals(OpenResult.Status.PERMANENT_REJECT, full.status)
        assertEquals(ErrorCategory.LIMIT_EXCEEDED, full.category)
        // ... and offer() re-checks the quota (open/offer race) without evicting anything
        assertEquals(DeferredEnvelopes.Decision.REJECTED_QUOTA, d.offer(e3, r3early))
        // retry does not reset the deadline: after the residence time both become terminal markers
        clock.advance(500)
        assertEquals(DeferredEnvelopes.Decision.ALREADY_STORED, d.offer(x.env, x.a.e.open(x.env)))
        clock.advance(600)
        assertEquals(0, d.entries().size)
        assertEquals(2, d.quotaUsage()) // markers retained while the invitation is pending, counted in quota
        val marked = x.a.e.open(x.env) // terminal marker: not deferrable again
        assertEquals(OpenResult.Status.PERMANENT_REJECT, marked.status)
        assertEquals(DeferredEnvelopes.Decision.REJECTED_EXPIRED, d.offer(x.env, r1)) // stale genuine result
        assertEquals(ErrorCategory.LIMIT_EXCEEDED, x.a.e.open(e3).category) // markers not evicted
        assertEquals(DeferredEnvelopes.Decision.REJECTED_QUOTA, d.offer(e3, r3early))
        // once the last associated invitation ends the markers go away
        x.a.e.cancelInvitation(x.inv.invitationId)
        assertEquals(OpenResult.Status.PERMANENT_REJECT, x.a.e.open(x.env).status)
        d.sweep()
        assertEquals(0, d.quotaUsage())
        // a later explicit pairing creates a new bounded opportunity
        val inv2 = x.a.e.createInvitation()
        assertEquals(InvitationState.PENDING, x.a.e.listInvitations().first { it.invitationId == inv2.invitationId }.state)
        assertEquals(DeferredEnvelopes.Decision.STORED, d.offer(x.env, x.a.e.open(x.env)))
        // a later invitation does not extend an entry's eligibility: entry remembers inv2 only
        assertEquals(listOf(inv2.invitationId), d.entries().single().eligibleInvitations)
    }

    @Test
    fun deferralBytesQuotaAndClockUncertainty() {
        val clock = TestClock()
        val x = early(clock, E2eeConfig.builder().maxDeferredBytes(100).build())
        val d = x.a.e.deferredEnvelopes()
        val tooBig = x.a.e.open(x.env)
        assertEquals(OpenResult.Status.PERMANENT_REJECT, tooBig.status)
        assertEquals(ErrorCategory.LIMIT_EXCEEDED, tooBig.category)
        assertEquals(DeferredEnvelopes.Decision.NOT_DEFERRABLE, d.offer(x.env, tooBig))
        // offer() re-checks the byte quota (open/offer race) using genuine deferred results
        val z = early(TestClock(), E2eeConfig.builder().maxDeferredBytes((x.env.size * 3 / 2).toLong()).build())
        val z2 = z.b.e.seal(z.acc.relationshipId, "late!".toByteArray()).envelopeBytes()
        val rz1 = z.a.e.open(z.env); val rz2 = z.a.e.open(z2)
        assertEquals(OpenResult.Status.PAIRING_DEFERRED, rz2.status)
        assertEquals(DeferredEnvelopes.Decision.STORED, z.a.e.deferredEnvelopes().offer(z.env, rz1))
        assertEquals(DeferredEnvelopes.Decision.REJECTED_QUOTA, z.a.e.deferredEnvelopes().offer(z2, rz2))
        val y = early(clock)
        val dy = y.a.e.deferredEnvelopes()
        assertEquals(DeferredEnvelopes.Decision.STORED, dy.offer(y.env, y.a.e.open(y.env)))
        clock.wall -= 60_000 // rollback: pending invitations retired, deferrals expired rather than extended
        assertEquals(0, dy.entries().size)
        assertEquals(OpenResult.Status.PERMANENT_REJECT, y.a.e.open(y.env).status)
    }

    @Test
    fun revokedTombstoneIsNeverDeferred() {
        val x = early()
        // A completes, then revokes; a later invitation is pending
        x.a.e.completePairing(x.a.e.inspect(x.acc.responseText()) as InspectedResponse, PairingApproval.of(x.b.id))
        x.a.e.revokeRelationship(x.acc.relationshipId)
        x.a.e.createInvitation()
        val r = x.a.e.open(x.env)
        assertEquals(OpenResult.Status.PERMANENT_REJECT, r.status)
        assertEquals(ErrorCategory.PEER_REVOKED, r.category)
        assertEquals(DeferredEnvelopes.Decision.NOT_DEFERRABLE, x.a.e.deferredEnvelopes().offer(x.env, r))
    }
}
