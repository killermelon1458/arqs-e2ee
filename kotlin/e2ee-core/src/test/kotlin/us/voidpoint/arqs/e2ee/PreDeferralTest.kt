package us.voidpoint.arqs.e2ee

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import us.voidpoint.arqs.e2ee.internal.Ed25519Policy
import us.voidpoint.arqs.e2ee.internal.Wire
import us.voidpoint.arqs.e2ee.testing.TestInbox
import java.math.BigInteger

/**
 * PROTOCOL_V1 Draft Rev 3 §8.2.1: an unknown-relationship message is PAIRING_DEFERRED only after
 * every key-independent check passes; any failure is PERMANENT_REJECT. Deferred entries get the
 * complete §8.1 sequence after pairing.
 */
class PreDeferralTest {
    private val L = BigInteger.ONE.shiftLeft(252) + BigInteger("27742317777372353535851937790883648493")
    private fun le32(x: BigInteger) = x.toByteArray().reversedArray().copyOf(32)

    /** A has a PENDING invitation; B accepted it (B's relationship is unknown at A). */
    private class Setup(val a: Party, val b: Party, val acc: AcceptedInvitation)

    private fun setup(cfg: E2eeConfig = E2eeConfig.defaults()): Setup {
        val a = Party(config = cfg); val b = Party()
        val inv = a.e.createInvitation()
        val acc = b.e.acceptInvitation(b.e.inspect(inv.text()) as InspectedInvitation, PairingApproval.of(a.id))
        return Setup(a, b, acc)
    }

    private fun Setup.inner(payload: ByteArray = "hi".toByteArray(), rel: ByteArray = acc.relationshipId.raw(), mid: ByteArray = ByteArray(16) { 5 }) =
        Wire.encodeMessagePayload(CTX, rel, b.id.raw(), a.id.raw(), mid, payload)

    /** Envelope to A of inner [p] signed by B, with the signature replaced by [mutate]. */
    private fun Setup.envelope(p: ByteArray = inner(), mutate: (ByteArray) -> ByteArray = { it }): ByteArray {
        val signed = b.signInner(p)
        val sig = signed.copyOfRange(signed.size - 64, signed.size)
        return encryptTo(a.e.publicIdentity, Wire.encodeCoseSign1(p, mutate(sig)))
    }

    private fun assertReject(r: OpenResult, c: ErrorCategory) {
        assertEquals(OpenResult.Status.PERMANENT_REJECT, r.status); assertEquals(c, r.category); assertNull(r.verifiedMessage)
    }

    @Test
    fun wellFormedUnknownMessageIsDeferred() {
        val s = setup()
        val r = s.a.e.open(s.envelope())
        assertEquals(OpenResult.Status.PAIRING_DEFERRED, r.status)
        assertEquals(1, r.eligibleInvitations.size)
    }

    @Test
    fun keyIndependentSignatureEncodingFailuresAreRejectedBeforeDeferral() {
        val s = setup()
        val sPlusL: (ByteArray) -> ByteArray = { it.copyOf(32) + le32(BigInteger(1, it.copyOfRange(32, 64).reversedArray()) + L) }
        assertReject(s.a.e.open(s.envelope(mutate = sPlusL)), ErrorCategory.INVALID_SIGNATURE)
        assertReject(s.a.e.open(s.envelope(mutate = { it.copyOf(32) + le32(L) })), ErrorCategory.INVALID_SIGNATURE) // S == L
        for (so in Ed25519Policy.smallOrderEncodingsForTest()) {
            assertReject(s.a.e.open(s.envelope(mutate = { so + it.copyOfRange(32, 64) })), ErrorCategory.INVALID_SIGNATURE)
        }
        val nonCanonicalY = hex("ee" + "ff".repeat(30) + "7f") // y = p + 1
        assertReject(s.a.e.open(s.envelope(mutate = { nonCanonicalY + it.copyOfRange(32, 64) })), ErrorCategory.INVALID_SIGNATURE)
        val signBitXZero = hex("01" + "00".repeat(30) + "80") // y = 1 with sign bit set
        assertReject(s.a.e.open(s.envelope(mutate = { signBitXZero + it.copyOfRange(32, 64) })), ErrorCategory.INVALID_SIGNATURE)
    }

    /** A canonical y < p for which no x exists (found with the provider decoder). */
    private fun undecodableCanonicalR(): ByteArray {
        for (i in 2..200) {
            val y = ByteArray(32).also { it[0] = i.toByte() }
            if (!Ed25519Policy.decodesByProvider(y)) return y
        }
        error("none found")
    }

    @Test
    fun undecodableCanonicalRAndWrongSignatureAreDeferredThenRejectedByFullRerun() {
        // SPEC-18 (draft): R decodability is NOT a pre-deferral check; signature validity cannot be.
        val s = setup()
        val r0 = undecodableCanonicalR()
        val e1 = s.envelope(inner(s, mid = ByteArray(16) { 1 })) { r0 + it.copyOfRange(32, 64) }
        val e2 = s.envelope(inner(s, mid = ByteArray(16) { 2 })) { it.copyOf().also { x -> x[40] = (x[40].toInt() xor 1).toByte() } }
        val e3 = s.envelope(inner(s, mid = ByteArray(16) { 3 }))
        val d = s.a.e.deferredEnvelopes()
        for (e in listOf(e1, e2, e3)) {
            val r = s.a.e.open(e)
            assertEquals(OpenResult.Status.PAIRING_DEFERRED, r.status)
            assertEquals(DeferredEnvelopes.Decision.STORED, d.offer(e, r))
        }
        s.a.e.completePairing(s.a.e.inspect(s.acc.responseText()) as InspectedResponse, PairingApproval.of(s.b.id))
        val out = d.reprocess(TestInbox()).map { it.outcome to it.category }
        assertEquals(listOf(
            ReceiveOutcome.PERMANENT_REJECT to ErrorCategory.INVALID_SIGNATURE,
            ReceiveOutcome.PERMANENT_REJECT to ErrorCategory.INVALID_SIGNATURE,
            ReceiveOutcome.ACCEPTED to null,
        ), out)
        assertEquals(0, d.entries().size)
    }

    private fun inner(s: Setup, mid: ByteArray) = with(s) { inner(mid = mid) }

    @Test
    fun payloadLimitAndCapacityAreCheckedBeforeDeferral() {
        val s = setup(E2eeConfig.builder().maxPayloadBytes(64).maxDeferredEntries(1).build())
        assertReject(s.a.e.open(s.envelope(s.inner(ByteArray(65)))), ErrorCategory.PAYLOAD_TOO_LARGE)
        val at = s.envelope(s.inner(ByteArray(64)))
        val r = s.a.e.open(at)
        assertEquals(OpenResult.Status.PAIRING_DEFERRED, r.status)
        assertEquals(DeferredEnvelopes.Decision.STORED, s.a.e.deferredEnvelopes().offer(at, r))
        // capacity exhausted: a further distinct input is rejected, the stored one stays deferrable
        assertReject(s.a.e.open(s.envelope(s.inner(ByteArray(10)))), ErrorCategory.LIMIT_EXCEEDED)
        assertEquals(OpenResult.Status.PAIRING_DEFERRED, s.a.e.open(at).status)
        val none = setup(E2eeConfig.builder().maxDeferredEntries(0).build())
        assertReject(none.a.e.open(none.envelope()), ErrorCategory.LIMIT_EXCEEDED)
    }

    @Test
    fun tombstoneMatchesRelationshipIdOnlyNeverTheSenderId() {
        val s = setup()
        s.a.e.completePairing(s.a.e.inspect(s.acc.responseText()) as InspectedResponse, PairingApproval.of(s.b.id))
        s.a.e.revokeRelationship(s.acc.relationshipId)
        s.a.e.createInvitation() // a new pending invitation
        assertReject(s.a.e.open(s.envelope()), ErrorCategory.PEER_REVOKED)
        // the same (revoked) sender under a fresh relationship ID: may re-pair, so it is deferred
        val fresh = s.a.e.open(s.envelope(s.inner(rel = ByteArray(32) { 9 })))
        assertEquals(OpenResult.Status.PAIRING_DEFERRED, fresh.status)
        assertTrue(fresh.verifiedMessage == null)
    }

    @Test
    fun noEligibleInvitationRejects() {
        val s = setup()
        val inv = s.a.e.listInvitations().single()
        s.a.e.cancelInvitation(inv.invitationId)
        assertReject(s.a.e.open(s.envelope()), ErrorCategory.UNKNOWN_PEER)
    }
}
