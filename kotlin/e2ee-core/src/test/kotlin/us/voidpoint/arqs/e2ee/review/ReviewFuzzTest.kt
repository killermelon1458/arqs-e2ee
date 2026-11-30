package us.voidpoint.arqs.e2ee.review

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Test
import us.voidpoint.arqs.e2ee.ArtifactText
import us.voidpoint.arqs.e2ee.E2eeException
import us.voidpoint.arqs.e2ee.OpenResult
import us.voidpoint.arqs.e2ee.Party
import us.voidpoint.arqs.e2ee.encryptTo
import us.voidpoint.arqs.e2ee.pair
import java.util.Random

/** Review: mutation fuzzing of open()/inspect paths; asserts no unexpected exception and no acceptance of mutants. */
class ReviewFuzzTest {
    private fun mutate(rnd: Random, src: ByteArray): ByteArray {
        val b = src.copyOf()
        when (rnd.nextInt(4)) {
            0 -> repeat(1 + rnd.nextInt(3)) { b[rnd.nextInt(b.size)] = rnd.nextInt(256).toByte() }
            1 -> return b.copyOf(rnd.nextInt(b.size))
            2 -> return b + ByteArray(1 + rnd.nextInt(4)) { rnd.nextInt(256).toByte() }
            else -> { val i = rnd.nextInt(b.size); b[i] = (b[i].toInt() xor (1 shl rnd.nextInt(8))).toByte() }
        }
        return b
    }

    @Test
    fun envelopeAndInnerMutantsNeverVerifyOrThrow() {
        val a = Party(); val b = Party()
        val p = pair(a, b)
        val env = a.e.seal(p.relationshipId, ByteArray(40) { it.toByte() }).envelopeBytes()
        val signed = b.decryptSigned(env)
        val rnd = Random(1234)
        var verified = 0
        repeat(3000) {
            val m = mutate(rnd, env)
            val r = b.e.open(m)
            if (r.status == OpenResult.Status.VERIFIED && !m.contentEquals(env)) verified++
            assertNotEquals(OpenResult.Status.TRANSIENT, r.status)
        }
        // mutate the signed plaintext and re-encrypt properly: exercises COSE/CBOR parser behind HPKE
        repeat(3000) {
            val m = mutate(rnd, signed)
            val r = b.e.open(encryptTo(b.e.publicIdentity, m))
            if (r.status == OpenResult.Status.VERIFIED && !m.contentEquals(signed)) verified++
            assertNotEquals(OpenResult.Status.TRANSIENT, r.status)
        }
        assertEquals(0, verified)
    }

    @Test
    fun artifactMutantsOnlyThrowE2eeException() {
        val a = Party(); val b = Party()
        val inv = a.e.createInvitation().artifactBytes()
        val rnd = Random(99)
        var accepted = 0
        repeat(5000) {
            val m = mutate(rnd, inv)
            try { b.e.inspectBytes(m); if (!m.contentEquals(inv)) accepted++ } catch (e: E2eeException) { }
            try { b.e.inspect(ArtifactText.PREFIX + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(m)) } catch (e: E2eeException) { }
        }
        assertEquals(0, accepted)
    }
}
