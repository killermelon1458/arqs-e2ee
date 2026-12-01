package us.voidpoint.arqs.e2ee.review

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Disabled
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource
import us.voidpoint.arqs.e2ee.AcceptanceHandler
import us.voidpoint.arqs.e2ee.CTX
import us.voidpoint.arqs.e2ee.DeferredEnvelopes
import us.voidpoint.arqs.e2ee.E2eeConfig
import us.voidpoint.arqs.e2ee.E2eeException
import us.voidpoint.arqs.e2ee.ErrorCategory
import us.voidpoint.arqs.e2ee.InspectedInvitation
import us.voidpoint.arqs.e2ee.InspectedResponse
import us.voidpoint.arqs.e2ee.OpenResult
import us.voidpoint.arqs.e2ee.PairingApproval
import us.voidpoint.arqs.e2ee.Party
import us.voidpoint.arqs.e2ee.ReceiveOutcome
import us.voidpoint.arqs.e2ee.RelationshipId
import us.voidpoint.arqs.e2ee.expectError
import us.voidpoint.arqs.e2ee.internal.Crypto
import us.voidpoint.arqs.e2ee.internal.Wire
import us.voidpoint.arqs.e2ee.internal.X25519Policy
import us.voidpoint.arqs.e2ee.pair
import us.voidpoint.arqs.e2ee.store.InvitationState
import us.voidpoint.arqs.e2ee.store.RelationshipState
import us.voidpoint.arqs.e2ee.store.SecurityStore
import us.voidpoint.arqs.e2ee.store.TerminalReason
import us.voidpoint.arqs.e2ee.testing.FaultInjectingSecurityStore
import us.voidpoint.arqs.e2ee.testing.InMemorySecurityStore
import us.voidpoint.arqs.e2ee.testing.TestClock
import us.voidpoint.arqs.e2ee.testing.TestInbox
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Independent AI-assisted review of Draft Revision 4 (docs/reviews/REV4_REVIEW_KOTLIN_SPEC.md).
 *
 * Tests named `kr4_xx_*` are PoCs for findings. Tests annotated @Disabled assert the behaviour the
 * Rev 4 text requires and FAIL on the reviewed code (verified by running them with the annotation
 * removed); remove @Disabled once the finding is fixed. All other tests pass on the reviewed code and
 * are either regression controls for Rev 4 decisions or characterisations of spec gaps.
 */
class Rev4ReviewTest {

    private val day = 24L * 3600 * 1000

    // ------------------------------------------------------------------ PY-F06b (§6.1) clock failure

    /**
     * KR4-01. §6.1 (Rev 4): when time is known unreliable, a PENDING invitation may be recorded EXPIRED
     * only with evidence independent of the unreliable wall clock. listInvitations() never consults
     * isWallClockReliable(), so a known-unreliable, future-skewed wall clock is persisted as
     * EXPIRED_WALL_CLOCK (instead of CANCELLED/CLOCK_FAILURE, which createInvitation/completePairing record).
     */
    @Test
    @Disabled("KR4-01: fails on reviewed code (records EXPIRED/EXPIRED_WALL_CLOCK)")
    fun kr4_01_listInvitationsUnderKnownUnreliableClockMustNotUseWallClockAsExpiryEvidence() {
        val a = Party()
        val inv = a.e.createInvitation()
        a.clock.reliable = false
        a.clock.wall += 3 * day // wrong, platform-flagged wall time; monotonic time NOT advanced
        val info = a.e.listInvitations().single { it.invitationId == inv.invitationId }
        assertNotEquals(TerminalReason.EXPIRED_WALL_CLOCK, info.terminalReason, "unreliable wall clock used as expiry evidence")
        assertNotEquals(InvitationState.EXPIRED, info.state)
    }

    /** Control for KR4-01: the gated paths behave as Rev 4 requires (CANCELLED/CLOCK_FAILURE). */
    @Test
    fun kr4_01_control_gatedPathCancelsWithoutIndependentEvidence() {
        val a = Party()
        val inv = a.e.createInvitation()
        a.clock.reliable = false
        a.clock.wall += 3 * day
        expectError(ErrorCategory.CLOCK_UNRELIABLE) { a.e.createInvitation() }
        val info = a.e.listInvitations().single { it.invitationId == inv.invitationId }
        assertEquals(InvitationState.CANCELLED, info.state)
        assertEquals(TerminalReason.CLOCK_FAILURE, info.terminalReason)
    }

    /** PY-F06b control: monotonic evidence from ANOTHER boot domain is never used (CANCELLED). */
    @Test
    fun pyF06b_monotonicFromDifferentDomainIsNotEvidence() {
        val a = Party()
        val inv = a.e.createInvitation()
        a.clock.domain = "test-boot-2"
        a.clock.monoNanos += 10 * day * 1_000_000
        a.clock.wall -= 1000 // rollback below the high-water mark
        expectError(ErrorCategory.CLOCK_UNRELIABLE) { a.e.createInvitation() }
        val info = a.e.listInvitations().single { it.invitationId == inv.invitationId }
        assertEquals(InvitationState.CANCELLED, info.state)
        assertEquals(TerminalReason.CLOCK_FAILURE, info.terminalReason)
    }

    /** PY-F06b control: same-domain monotonic evidence of expiry records EXPIRED on clock failure. */
    @Test
    fun pyF06b_sameDomainMonotonicEvidenceRecordsExpired() {
        val a = Party()
        val inv = a.e.createInvitation()
        a.clock.monoNanos += 2 * day * 1_000_000
        a.clock.wall -= 1000 // rollback below the high-water mark
        expectError(ErrorCategory.CLOCK_UNRELIABLE) { a.e.createInvitation() }
        val info = a.e.listInvitations().single { it.invitationId == inv.invitationId }
        assertEquals(InvitationState.EXPIRED, info.state)
        assertEquals(TerminalReason.EXPIRED_MONOTONIC, info.terminalReason)
    }

    // ------------------------------------------------------------------ KR-R8 (§6.4) key reuse

    private fun inviteFrom(a: Party, b: Party): InspectedInvitation = b.e.inspect(a.e.createInvitation().text()) as InspectedInvitation

    /** A response to [a]'s new invitation signed by [signer] carrying encryption key [x] (valid self-signature). */
    private fun forgedResponse(a: Party, x: ByteArray, signer: Party): InspectedResponse {
        val ii = inviteFrom(a, signer)
        val payload = Wire.encodeResponsePayload(ii.invitationId.toByteArray(), ii.invitationHash.toByteArray(), CTX, x,
            signer.e.publicIdentity.ed25519PublicKey())
        return a.e.inspectBytes(signer.signInner(payload)) as InspectedResponse
    }

    /** An invitation signed by [signer] carrying encryption key [x], inspected by [b] (responder side). */
    private fun forgedInvitation(b: Party, x: ByteArray, signer: Party): InspectedInvitation {
        val payload = Wire.encodeInvitationPayload(Crypto.randomBytes(32), CTX, x, signer.e.publicIdentity.ed25519PublicKey())
        return b.e.inspectBytes(signer.signInner(payload)) as InspectedInvitation
    }

    private fun xAcceptableParty(): Party {
        var p = Party()
        while (!X25519Policy.isAcceptable(p.e.publicIdentity.ed25519PublicKey())) p = Party()
        return p
    }

    /**
     * KR-R8 control, responder side (acceptInvitation): (b) an ACTIVE peer's encryption key blocks a new
     * identity, a REVOKED one does not; (a) a known peer's signing key is reserved in any state,
     * including cross-type (as the new identity's X25519 key).
     */
    @Test
    fun keyReuseResponderSide() {
        val a = Party()
        val v = xAcceptableParty()
        val rel = pair(a, v).relationshipId
        // (b) cross-peer encryption key of an ACTIVE peer
        val squatX = forgedInvitation(a, v.e.publicIdentity.x25519PublicKey(), Party())
        expectError(ErrorCategory.KEY_REUSE) { a.e.acceptInvitation(squatX, PairingApproval.of(squatX.peerIdentityId)) }
        // (a) cross-type: new X25519 key equals the known peer's Ed25519 key
        val squatEdAsX = forgedInvitation(a, v.e.publicIdentity.ed25519PublicKey(), Party())
        expectError(ErrorCategory.KEY_REUSE) { a.e.acceptInvitation(squatEdAsX, PairingApproval.of(squatEdAsX.peerIdentityId)) }
        assertTrue(a.e.revokeRelationship(rel))
        // after revocation: the encryption key no longer blocks, the signing key (cross-type) still does
        val squatX2 = forgedInvitation(a, v.e.publicIdentity.x25519PublicKey(), Party())
        a.e.acceptInvitation(squatX2, PairingApproval.of(squatX2.peerIdentityId))
        val squatEdAsX2 = forgedInvitation(a, v.e.publicIdentity.ed25519PublicKey(), Party())
        expectError(ErrorCategory.KEY_REUSE) { a.e.acceptInvitation(squatEdAsX2, PairingApproval.of(squatEdAsX2.peerIdentityId)) }
    }

    /**
     * KR-R8 control: no permanent encryption-key poisoning through the same-identity path. A squatter
     * holding V's encryption key blocks V's re-pairing only while ACTIVE; once it is revoked V re-pairs.
     */
    @Test
    fun squatterBlocksSameIdentityRepairingOnlyWhileActive() {
        val a = Party(); val v = Party()
        val first = pair(a, v).relationshipId
        assertTrue(a.e.revokeRelationship(first)); assertTrue(v.e.revokeRelationship(first))
        val squat = forgedResponse(a, v.e.publicIdentity.x25519PublicKey(), Party())
        val squatRel = a.e.completePairing(squat, PairingApproval.of(squat.peerIdentityId)).relationshipId
        // V (same identity as the REVOKED relationship) is now blocked by the ACTIVE squatter (rule (b))
        val ii = inviteFrom(a, v)
        val acc = v.e.acceptInvitation(ii, PairingApproval.of(a.id))
        val ir = a.e.inspect(acc.responseText()) as InspectedResponse
        expectError(ErrorCategory.KEY_REUSE) { a.e.completePairing(ir, PairingApproval.of(v.id)) }
        assertTrue(a.e.revokeRelationship(squatRel))
        val repaired = a.e.completePairing(ir, PairingApproval.of(v.id)).relationshipId
        assertEquals(RelationshipState.ACTIVE, a.e.relationships().single { it.relationshipId == repaired }.state)
    }

    // ------------------------------------------------------------------ K-07 replacement, concurrency

    enum class Mode { SERIALIZED, OPTIMISTIC }

    private fun store(m: Mode): SecurityStore = InMemorySecurityStore(
        if (m == Mode.SERIALIZED) InMemorySecurityStore.Isolation.SERIALIZED else InMemorySecurityStore.Isolation.OPTIMISTIC,
    )

    private fun race(tasks: List<() -> Any?>): List<Any?> {
        val pool = Executors.newFixedThreadPool(tasks.size)
        val start = CountDownLatch(1)
        try {
            val fs = tasks.map { t -> pool.submit(Callable<Any?> { start.await(); try { t() } catch (e: E2eeException) { e.category } }) }
            start.countDown()
            return fs.map { it.get(60, TimeUnit.SECONDS) }
        } finally { pool.shutdownNow() }
    }

    /**
     * K-07 rules 2 and 4 under real concurrency: several different new identities designating the same
     * old relationship, racing an explicit revocation of it. At most one replacement commits; a
     * replacement commits only while the old relationship was still ACTIVE; nothing is created by a
     * losing completion; the old relationship ends REVOKED.
     */
    @ParameterizedTest
    @EnumSource(Mode::class)
    fun concurrentReplacementsAndRevocationOfOneRelationship(mode: Mode) {
        repeat(5) {
            val a = Party(store = store(mode)); val b = Party()
            val old = pair(a, b).relationshipId
            val responses = (1..4).map { val n = Party(); val ii = inviteFrom(a, n)
                a.e.inspect(n.e.acceptInvitation(ii, PairingApproval.of(a.id)).responseText()) as InspectedResponse }
            val tasks: List<() -> Any?> = responses.map { r -> { a.e.completePairing(r, PairingApproval.replacing(r.peerIdentityId, old)) } } +
                listOf({ a.e.revokeRelationship(old) })
            val results = race(tasks)
            val completed = results.dropLast(1).count { it !is ErrorCategory }
            assertTrue(completed <= 1, results.toString())
            assertTrue(results.dropLast(1).filterIsInstance<ErrorCategory>().all { it == ErrorCategory.STATE_CHANGED }, results.toString())
            val rels = a.e.relationships()
            assertEquals(RelationshipState.REVOKED, rels.single { it.relationshipId == old }.state)
            assertEquals(1 + completed, rels.size, rels.toString())
            // revokeRelationship returns false iff a replacement revoked it first
            assertEquals(completed == 1, results.last() == false, results.toString())
        }
    }

    /**
     * K-07 + KR-R8 under concurrency: two new identities sharing one encryption key, each replacing a
     * different ACTIVE relationship, race. Rule (b) must still hold: never two ACTIVE peers with one key.
     */
    @ParameterizedTest
    @EnumSource(Mode::class)
    fun concurrentReplacementsSharingAnEncryptionKeyNeverBothActive(mode: Mode) {
        repeat(5) {
            val a = Party(store = store(mode))
            val old1 = pair(a, Party()).relationshipId
            val old2 = pair(a, Party()).relationshipId
            val shared = Party().e.publicIdentity.x25519PublicKey()
            val r1 = forgedResponse(a, shared, Party())
            val r2 = forgedResponse(a, shared, Party())
            val results = race(listOf(
                { a.e.completePairing(r1, PairingApproval.replacing(r1.peerIdentityId, old1)) },
                { a.e.completePairing(r2, PairingApproval.replacing(r2.peerIdentityId, old2)) },
            ))
            assertEquals(1, results.count { it !is ErrorCategory }, results.toString())
            assertEquals(listOf(ErrorCategory.KEY_REUSE), results.filterIsInstance<ErrorCategory>(), results.toString())
            val active = a.e.relationships().filter { it.state == RelationshipState.ACTIVE }
            assertEquals(1, active.count { it.peerIdentity.x25519PublicKey().contentEquals(shared) })
            // exactly one of the designated relationships was revoked
            assertEquals(1, a.e.relationships().count { it.relationshipId in setOf(old1, old2) && it.state == RelationshipState.REVOKED })
        }
    }

    /**
     * K-07 rule 4 characterisation (KR4-05, info): the responder-side replacement revokes the old
     * relationship at acceptInvitation, before the new peer has completed anything; if the initiator
     * never completes, the old relationship is gone and cannot be restored (by design, rule 5/7).
     */
    @Test
    fun kr4_05_responderReplacementIsIrreversibleEvenIfInitiatorNeverCompletes() {
        val a = Party(); val b = Party()
        val old = pair(a, b).relationshipId
        val a2 = Party()
        val ii = inviteFrom(a2, b)
        b.e.acceptInvitation(ii, PairingApproval.replacing(a2.id, old))
        a2.e.cancelInvitation(ii.invitationId) // the initiator abandons; b is never told
        assertEquals(RelationshipState.REVOKED, b.e.relationships().single { it.relationshipId == old }.state)
        assertEquals(OpenResult.Status.PERMANENT_REJECT, b.e.open(a.e.seal(old, ByteArray(1)).envelopeBytes()).status)
    }

    // ------------------------------------------------------------------ PY-F08 (§8.2) deferral bookkeeping

    private class Early(val a: Party, val b: Party, val rel: RelationshipId, val acc: InspectedResponse, val env: ByteArray)

    private fun early(a: Party): Early {
        val b = Party()
        val inv = a.e.createInvitation()
        val acc = b.e.acceptInvitation(b.e.inspect(inv.text()) as InspectedInvitation, PairingApproval.of(a.id))
        val env = b.e.seal(acc.relationshipId, "early".toByteArray()).envelopeBytes()
        return Early(a, b, acc.relationshipId, a.e.inspect(acc.responseText()) as InspectedResponse, env)
    }

    /**
     * KR4-02 characterisation (spec gap, passes on reviewed code): an entry kept under rule 2/4
     * (CONSUMED invitation, TRANSIENT reprocess) is bounded only by a wall-clock deadline. If the wall
     * clock was wrong-ahead at first receipt and is later corrected (rollback, detected), the entry stays
     * in custody, counting against the quota, far beyond the configured residence time of local elapsed
     * time. Rev 4 explicitly exempts these entries from clock-uncertainty expiry.
     */
    @Test
    fun kr4_02_custodyEntryOutlivesResidenceAfterWallClockCorrection() {
        val clock = TestClock()
        val a = Party(clock, config = E2eeConfig.builder().maxDeferredEntries(1).build())
        clock.wall += 365 * day // wrong-ahead wall clock (not flagged by the platform)
        val x = early(a)
        val d = a.e.deferredEnvelopes()
        assertEquals(DeferredEnvelopes.Decision.STORED, d.offer(x.env, a.e.open(x.env)))
        a.e.completePairing(x.acc, PairingApproval.of(x.b.id))
        val failing = AcceptanceHandler { _, _ -> throw IllegalStateException("inbox temporarily unavailable") }
        assertEquals(ReceiveOutcome.TRANSIENT, d.reprocess(failing).single().outcome)
        clock.wall -= 365 * day // corrected; detected as rollback by the next invitation operation
        expectError(ErrorCategory.CLOCK_UNRELIABLE) { a.e.createInvitation() }
        clock.advance(10 * a.config.maxDeferralMillis) // ten residence periods of real elapsed time
        assertEquals(1, d.entries().size) // still in custody; quota (1) still consumed
        assertEquals(1, d.quotaUsage())
    }

    /**
     * KR4-03 characterisation (spec contradiction, passes on reviewed code): rule 4 says a TRANSIENT
     * reprocess MUST keep the ciphertext until its deadline, and the clock paragraph says rule-4 entries
     * end only at the deadline or after a complete reprocess; rule 3 says an entry with no PENDING or
     * CONSUMED invitation is removed early. Kotlin keeps the TRANSIENT entry only for the duration of the
     * reprocess call; the next sweep after its invitation ends removes it.
     */
    @Test
    fun kr4_03_transientReprocessRetentionEndsAtNextSweep() {
        val fs = FaultInjectingSecurityStore(InMemorySecurityStore())
        val a = Party(store = fs)
        val x = early(a)
        val d = a.e.deferredEnvelopes()
        assertEquals(DeferredEnvelopes.Decision.STORED, d.offer(x.env, a.e.open(x.env)))
        fs.failOperation = "readRelationship" // open() inside reprocess fails transiently
        assertEquals(ReceiveOutcome.TRANSIENT, d.reprocess(TestInbox()).single().outcome)
        fs.failOperation = null
        assertEquals(1, d.entries().size) // retained by rule 4 so far
        a.e.cancelInvitation(a.e.listInvitations().single().invitationId)
        assertEquals(0, d.entries().size) // rule 3 wins on the next sweep
    }
}
