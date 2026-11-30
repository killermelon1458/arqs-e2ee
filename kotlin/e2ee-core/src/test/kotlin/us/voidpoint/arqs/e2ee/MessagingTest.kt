package us.voidpoint.arqs.e2ee

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import us.voidpoint.arqs.e2ee.internal.CborWriter
import us.voidpoint.arqs.e2ee.internal.Crypto
import us.voidpoint.arqs.e2ee.internal.Wire
import us.voidpoint.arqs.e2ee.testing.InMemorySecurityStore
import us.voidpoint.arqs.e2ee.testing.TestInbox
import java.util.Random

class MessagingTest {

    private fun accepted(p: Party, env: ByteArray, inbox: TestInbox = TestInbox()): AcceptanceResult {
        val r = p.e.open(env)
        assertEquals(OpenResult.Status.VERIFIED, r.status, r.toString())
        return p.e.acceptVerified(r.verifiedMessage!!, inbox)
    }

    private fun rejected(p: Party, env: ByteArray): ErrorCategory {
        val r = p.e.open(env)
        assertEquals(OpenResult.Status.PERMANENT_REJECT, r.status, r.toString())
        assertEquals(ReceiveOutcome.PERMANENT_REJECT, r.outcome)
        return r.category!!
    }

    @Test
    fun roundTripsBothDirectionsWithEmptyBinaryAndMaximumPayloads() {
        val cfg = E2eeConfig.builder().maxPayloadBytes(70_000).build()
        val pr = pair(Party(config = cfg), Party(config = cfg))
        val rnd = Random(7)
        for (size in listOf(0, 1, 255, 256, 65_535, 65_536, 70_000)) {
            val data = ByteArray(size).also { rnd.nextBytes(it) }
            for ((from, to) in listOf(pr.a to pr.b, pr.b to pr.a)) {
                val s = from.e.seal(pr.relationshipId, data)
                val r = to.e.open(s.envelopeBytes())
                val v = r.verifiedMessage!!
                assertArrayEquals(data, v.payload())
                assertEquals(s.messageId, v.messageId)
                assertEquals(from.id, v.senderIdentityId)
                assertEquals(to.id, v.recipientIdentityId)
                assertEquals(pr.relationshipId, v.relationshipId)
                assertFalse(v.toString().contains(data.take(4).toByteArray().hex()) && size > 8)
                val inbox = TestInbox()
                assertEquals(ReceiveOutcome.ACCEPTED, to.e.acceptVerified(v, inbox).outcome)
                assertArrayEquals(data, (to.store as InMemorySecurityStore).snapshot().appData(TestInbox.key(v)))
            }
        }
        expectError(ErrorCategory.PAYLOAD_TOO_LARGE) { pr.a.e.seal(pr.relationshipId, ByteArray(70_001)) }
    }

    @Test
    fun envelopeStructureAndFreshRandomness() {
        val pr = pair(Party(), Party())
        val s1 = pr.a.e.seal(pr.relationshipId, "x".toByteArray())
        val s2 = pr.a.e.seal(pr.relationshipId, "x".toByteArray())
        assertFalse(s1.envelopeBytes().contentEquals(s2.envelopeBytes()))
        val env = Wire.decodeEnvelope(s1.envelopeBytes(), 1 shl 20)
        assertArrayEquals(pr.b.id.toByteArray(), env.recipientId)
        val signed = pr.b.decryptSigned(s1.envelopeBytes())
        assertEquals(32 + signed.size + 16, env.encAndCt.size)
        assertEquals(0xd2, signed[0].toInt() and 0xff)
    }

    @Test
    fun tamperingAnyByteIsRejected() {
        val pr = pair(Party(), Party())
        val env = pr.a.e.seal(pr.relationshipId, ByteArray(40) { it.toByte() }).envelopeBytes()
        val reasons = HashMap<ErrorCategory, Int>()
        for (i in env.indices) {
            val t = env.copyOf(); t[i] = (t[i].toInt() xor 0x01).toByte()
            val r = pr.b.e.open(t)
            assertEquals(OpenResult.Status.PERMANENT_REJECT, r.status, "byte $i")
            reasons.merge(r.category!!, 1, Int::plus)
        }
        // header tampering, enc tampering and ct/tag tampering all occurred and all were rejected
        assertTrue(reasons.containsKey(ErrorCategory.DECRYPTION_FAILED))
        assertTrue(reasons.containsKey(ErrorCategory.WRONG_RECIPIENT))
        // truncation and extension
        assertEquals(OpenResult.Status.PERMANENT_REJECT, pr.b.e.open(env.copyOf(env.size - 1)).status)
        assertEquals(OpenResult.Status.PERMANENT_REJECT, pr.b.e.open(env + byteArrayOf(0)).status)
    }

    @Test
    fun alteredHeaderOrInfoEvenIfCanonicalFails() {
        val pr = pair(Party(), Party())
        val signed = pr.b.decryptSigned(pr.a.e.seal(pr.relationshipId, "p".toByteArray()).envelopeBytes())
        val pub = pr.b.e.publicIdentity
        // HPKE sealed with an info that differs from the reconstructed header-derived info
        val wrongInfo = CborWriter().array(2).text("arqs-e2ee.hpke").raw(Wire.outerHeader(ByteArray(32))).toByteArray()
        val ct = Crypto.hpkeSeal(pub.xRaw(), wrongInfo, signed)
        assertEquals(ErrorCategory.DECRYPTION_FAILED, rejected(pr.b, Wire.encodeEnvelope(pub.identityId.raw(), ct)))
        // unsupported envelope version and profile
        val encCt = Crypto.hpkeSeal(pub.xRaw(), Wire.hpkeInfo(pub.identityId.raw()), signed)
        val v2 = CborWriter().array(2).array(3).uint(2).text(Wire.PROFILE).bytes(pub.identityId.raw()).bytes(encCt).toByteArray()
        assertEquals(ErrorCategory.UNSUPPORTED_VERSION, rejected(pr.b, v2))
        val p2 = CborWriter().array(2).array(3).uint(1).text("hpke-ed25519.v2").bytes(pub.identityId.raw()).bytes(encCt).toByteArray()
        assertEquals(ErrorCategory.UNSUPPORTED_PROFILE, rejected(pr.b, p2))
        // enc||ct shorter than 48 bytes
        val short = CborWriter().array(2).raw(Wire.outerHeader(pub.identityId.raw())).bytes(ByteArray(47)).toByteArray()
        assertEquals(ErrorCategory.INVALID_ARTIFACT, rejected(pr.b, short))
        // low-order / non-canonical enc is rejected before HPKE
        for (enc in listOf(ByteArray(32), ByteArray(32).also { it[0] = 1 }, encCt.copyOf(32).also { it[31] = (it[31].toInt() or 0x80).toByte() })) {
            val bad = Wire.encodeEnvelope(pub.identityId.raw(), enc + encCt.copyOfRange(32, encCt.size))
            assertEquals(ErrorCategory.INVALID_KEY, rejected(pr.b, bad)) // prevalidation, provider never called
        }
    }

    @Test
    fun wrongRecipientAndReEncryptionToWrongRecipient() {
        val a = Party(); val b = Party(); val c = Party()
        val ab = pair(a, b); pair(a, c)
        val env = a.e.seal(ab.relationshipId, "for b".toByteArray()).envelopeBytes()
        assertEquals(ErrorCategory.WRONG_RECIPIENT, rejected(c, env))
        // B (malicious) re-encrypts A's signed message to C: inner recipient is B -> rejected by C
        val signed = b.decryptSigned(env)
        assertEquals(ErrorCategory.WRONG_RECIPIENT, rejected(c, encryptTo(c.e.publicIdentity, signed)))
    }

    @Test
    fun validHpkeFromUnknownSignerAndImpersonation() {
        val a = Party(); val b = Party(); val mallory = Party()
        val ab = pair(a, b)
        val bPub = b.e.publicIdentity
        // Mallory claims to be A on the A-B relationship but signs with her key
        val inner = Wire.encodeMessagePayload(CTX, ab.relationshipId.raw(), a.id.raw(), b.id.raw(), ByteArray(16) { 1 }, "evil".toByteArray())
        assertEquals(ErrorCategory.INVALID_SIGNATURE, rejected(b, encryptTo(bPub, mallory.signInner(inner))))
        // Mallory as herself on A-B relationship: sender is not the pinned peer
        val inner2 = Wire.encodeMessagePayload(CTX, ab.relationshipId.raw(), mallory.id.raw(), b.id.raw(), ByteArray(16) { 2 }, "evil".toByteArray())
        assertEquals(ErrorCategory.UNKNOWN_PEER, rejected(b, encryptTo(bPub, mallory.signInner(inner2))))
        // unknown relationship ID and no pending invitation
        val inner3 = Wire.encodeMessagePayload(CTX, ByteArray(32) { 5 }, mallory.id.raw(), b.id.raw(), ByteArray(16) { 3 }, ByteArray(0))
        assertEquals(ErrorCategory.UNKNOWN_PEER, rejected(b, encryptTo(bPub, mallory.signInner(inner3))))
    }

    @Test
    fun wrongRelationshipContextAndProfileInsideSignedMessage() {
        val a = Party(); val b = Party(); val c = Party()
        val ab = pair(a, b); val ac = pair(a, c)
        val bPub = b.e.publicIdentity
        // A signs for the A-C relationship but addresses B
        val wrongRel = Wire.encodeMessagePayload(CTX, ac.relationshipId.raw(), a.id.raw(), b.id.raw(), ByteArray(16), ByteArray(1))
        assertEquals(ErrorCategory.UNKNOWN_PEER, rejected(b, encryptTo(bPub, a.signInner(wrongRel))))
        val wrongCtx = Wire.encodeMessagePayload("com.other.app", ab.relationshipId.raw(), a.id.raw(), b.id.raw(), ByteArray(16), ByteArray(1))
        assertEquals(ErrorCategory.CONTEXT_MISMATCH, rejected(b, encryptTo(bPub, a.signInner(wrongCtx))))
        val wrongProfile = CborWriter().array(9).text("arqs-e2ee.message").uint(1).text("hpke-ed25519.v2").text(CTX)
            .bytes(ab.relationshipId.raw()).bytes(a.id.raw()).bytes(b.id.raw()).bytes(ByteArray(16)).bytes(ByteArray(1)).toByteArray()
        assertEquals(ErrorCategory.UNSUPPORTED_PROFILE, rejected(b, encryptTo(bPub, a.signInner(wrongProfile))))
        val wrongRecipientInner = Wire.encodeMessagePayload(CTX, ab.relationshipId.raw(), a.id.raw(), c.id.raw(), ByteArray(16), ByteArray(1))
        assertEquals(ErrorCategory.WRONG_RECIPIENT, rejected(b, encryptTo(bPub, a.signInner(wrongRecipientInner))))
        // correct construction for comparison is accepted
        val ok = Wire.encodeMessagePayload(CTX, ab.relationshipId.raw(), a.id.raw(), b.id.raw(), ByteArray(16), ByteArray(1))
        assertEquals(ReceiveOutcome.ACCEPTED, accepted(b, encryptTo(bPub, a.signInner(ok))).outcome)
    }

    @Test
    fun sizeLimitsEnforcedBeforeProcessing() {
        val cfg = E2eeConfig.builder().maxPayloadBytes(100).build()
        val a = Party(config = cfg); val b = Party(config = cfg)
        val ab = pair(a, b)
        val bigA = Party(config = E2eeConfig.builder().maxPayloadBytes(5000).build())
        // signed message carrying a 200-byte payload: within envelope bound (100+1024) but over payload policy
        val inner = Wire.encodeMessagePayload(CTX, ab.relationshipId.raw(), a.id.raw(), b.id.raw(), ByteArray(16), ByteArray(200))
        assertEquals(ErrorCategory.PAYLOAD_TOO_LARGE, rejected(b, encryptTo(b.e.publicIdentity, a.signInner(inner))))
        // oversized envelope rejected without parsing
        assertEquals(ErrorCategory.PAYLOAD_TOO_LARGE, rejected(b, ByteArray(100 + 1024 + 1)))
        assertNotNull(bigA)
    }

    @Test
    fun verifiedMessageCannotBeForgedOrReusedAcrossEngines() {
        val pr = pair(Party(), Party())
        val v = pr.b.e.open(pr.a.e.seal(pr.relationshipId, "m".toByteArray()).envelopeBytes()).verifiedMessage!!
        val payloadCopy = v.payload(); payloadCopy[0] = 'X'.code.toByte()
        assertArrayEquals("m".toByteArray(), v.payload()) // immutable
        // another engine instance over the same store does not accept objects it did not issue
        val other = E2ee.load(pr.b.store, pr.b.protector, pr.b.config, pr.b.clock)
        val r = other.acceptVerified(v, TestInbox())
        assertEquals(ReceiveOutcome.PERMANENT_REJECT, r.outcome)
        assertEquals(ErrorCategory.INVALID_ARGUMENT, r.category)
        assertEquals(ReceiveOutcome.ACCEPTED, pr.b.e.acceptVerified(v, TestInbox()).outcome)
    }
}
