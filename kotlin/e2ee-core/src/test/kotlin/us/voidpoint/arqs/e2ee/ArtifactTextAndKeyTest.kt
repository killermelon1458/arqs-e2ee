package us.voidpoint.arqs.e2ee

import com.google.crypto.tink.subtle.Ed25519Sign
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import us.voidpoint.arqs.e2ee.codec.WireCodec
import us.voidpoint.arqs.e2ee.internal.Ed25519Policy
import us.voidpoint.arqs.e2ee.internal.Wire
import us.voidpoint.arqs.e2ee.internal.X25519Policy
import java.math.BigInteger

class ArtifactTextAndKeyTest {

    @Test
    fun textRoundTripAndStrictness() {
        val art = Party().e.createInvitation().artifactBytes()
        val t = ArtifactText.encode(art)
        assertTrue(t.startsWith("e2ee1:"))
        assertArrayEquals(art, ArtifactText.decode(t))
        assertArrayEquals(art, ArtifactText.decode(" \t\r\n$t\n "))
        val body = t.substring(6)
        val bad = listOf(
            "E2EE1:$body", "e2ee2:$body", "e2ee1: $body", "e2ee1:" + body.substring(0, 10) + " " + body.substring(10),
            "e2ee1:$body=", "e2ee1:$body==", "e2ee1:" + body.replace('-', '+').replace('_', '/').let { if (it == body) "$it+" else it },
            "e2ee1:", "e2ee1:A", " $t", t + "\u000b", " ".repeat(257) + t,
        )
        for (b in bad) expectError(ErrorCategory.INVALID_ARTIFACT) { ArtifactText.decode(b) }
        // canonical zero unused bits: flip the last character's low bits
        val lastIdx = body.length - 1
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        if (body.length % 4 != 0) {
            val v = alphabet.indexOf(body[lastIdx])
            val nonCanon = alphabet[v or 1]
            if (nonCanon != body[lastIdx]) expectError(ErrorCategory.INVALID_ARTIFACT) { ArtifactText.decode("e2ee1:" + body.substring(0, lastIdx) + nonCanon) }
        }
        // size bounds: 4,097 decoded bytes and >5,724 raw characters
        expectError(ErrorCategory.INVALID_ARTIFACT) { ArtifactText.decode("e2ee1:" + "A".repeat(5463)) }
        expectError(ErrorCategory.INVALID_ARTIFACT) { ArtifactText.decode(" ".repeat(5725)) }
        assertEquals(4096, ArtifactText.decode("e2ee1:" + "A".repeat(5460) + "AA").size.let { if (it == 4096) 4096 else it })
        expectError(ErrorCategory.INVALID_ARGUMENT) { ArtifactText.encode(ByteArray(4097)) }
        // exactly 256 exterior whitespace characters are tolerated
        assertArrayEquals(art, ArtifactText.decode(" ".repeat(128) + t + "\n".repeat(128)))
    }

    private val p = BigInteger.ONE.shiftLeft(255) - BigInteger.valueOf(19)
    private fun le(x: BigInteger) = x.toByteArray().reversedArray().copyOf(32)

    @Test
    fun x25519Predicate() {
        val lowOrder = X25519Policy.lowOrderForTest()
        assertEquals(5, lowOrder.size)
        for (u in lowOrder) assertFalse(X25519Policy.isAcceptable(u))
        // every canonical low-order point produces an all-zero DH output with a clamped scalar (Tink rejects it)
        val sk = Ed25519Sign.KeyPair.newKeyPair().privateKey
        for (u in lowOrder) {
            val r = runCatching { com.google.crypto.tink.subtle.X25519.computeSharedSecret(sk, u) }
            assertTrue(r.isFailure || r.getOrThrow().all { it.toInt() == 0 })
        }
        assertFalse(X25519Policy.isAcceptable(ByteArray(31)))
        assertFalse(X25519Policy.isAcceptable(ByteArray(33)))
        assertFalse(X25519Policy.isAcceptable(le(p)))
        assertFalse(X25519Policy.isAcceptable(le(p + BigInteger.ONE)))
        assertFalse(X25519Policy.isAcceptable(le(p + BigInteger.valueOf(9))))
        assertFalse(X25519Policy.isAcceptable(le(BigInteger.valueOf(9)).also { it[31] = 0x80.toByte() }))
        assertTrue(X25519Policy.isAcceptable(le(BigInteger.valueOf(9))))
        assertTrue(X25519Policy.isAcceptable(le(p - BigInteger.valueOf(2))))
        assertTrue(X25519Policy.isAcceptable(le(BigInteger.valueOf(2))))
    }

    @Test
    fun ed25519StrictnessOnRealSignatures() {
        val kp = Ed25519Sign.KeyPair.newKeyPair()
        val msg = "hello".toByteArray()
        val sig = Ed25519Sign(kp.privateKey).sign(msg)
        assertTrue(WireCodec.verifyEd25519(kp.publicKey, msg, sig))
        // S + L malleability
        val L = BigInteger.ONE.shiftLeft(252) + BigInteger("27742317777372353535851937790883648493")
        val s = BigInteger(1, sig.copyOfRange(32, 64).reversedArray())
        val sl = le(s + L)
        if (sl[31].toInt() and 0xff <= 0xff) {
            assertFalse(WireCodec.verifyEd25519(kp.publicKey, msg, sig.copyOfRange(0, 32) + sl))
        }
        // S = L exactly is rejected by the scalar check
        assertFalse(Ed25519Policy.isCanonicalScalar(le(L), 0))
        assertTrue(Ed25519Policy.isCanonicalScalar(le(L - BigInteger.ONE), 0))
        // wrong lengths / malformed R
        assertFalse(WireCodec.verifyEd25519(kp.publicKey, msg, sig.copyOf(63)))
        assertFalse(WireCodec.verifyEd25519(kp.publicKey.copyOf(31), msg, sig))
        val badR = sig.copyOf().also { for (i in 0 until 32) it[i] = 0xff.toByte(); it[31] = 0x7f } // y >= p
        assertFalse(WireCodec.verifyEd25519(kp.publicKey, msg, badR))
        // every small-order A and R rejected before the provider
        for (so in Ed25519Policy.smallOrderEncodingsForTest()) {
            assertFalse(WireCodec.verifyEd25519(so, msg, sig))
            assertFalse(WireCodec.verifyEd25519(kp.publicKey, msg, so + sig.copyOfRange(32, 64)))
        }
        // sign bit set with x = 0 (y = 1 / y = p-1) is non-canonical
        assertFalse(Ed25519Policy.isAcceptablePoint(hex("01" + "00".repeat(30) + "80")))
        assertFalse(Ed25519Policy.isAcceptablePoint(hex("ec" + "ff".repeat(30) + "ff")))
        // identity key substitution: a different key does not verify
        val other = Ed25519Sign.KeyPair.newKeyPair()
        assertFalse(WireCodec.verifyEd25519(other.publicKey, msg, sig))
    }

    @Test
    fun identityDerivation() {
        val x = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        val ed = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        val enc = Wire.encodeIdentity(x, ed)
        assertEquals("8301" + "5820" + x.hex() + "5820" + ed.hex(), enc.hex())
        val input = hex("83" + "72" + "arqs-e2ee.identity".toByteArray().hex() + "01" + enc.hex())
        assertArrayEquals(Wire.sha256(input), Wire.identityId(x, ed))
        assertEquals(PublicIdentity.of(x, ed).identityId.toHex(), Wire.sha256(input).hex())
        expectError(ErrorCategory.INVALID_KEY) { PublicIdentity.of(ByteArray(32), ed) }
        expectError(ErrorCategory.INVALID_KEY) { PublicIdentity.of(x, hex("01" + "00".repeat(31))) }
    }

    @Test
    fun relationshipAndInfoDerivations() {
        val ih = ByteArray(32) { 1 }; val rh = ByteArray(32) { 2 }
        val expect = Wire.sha256(hex("84" + "76" + "arqs-e2ee.relationship".toByteArray().hex() + "01" + "5820" + ih.hex() + "5820" + rh.hex()))
        assertArrayEquals(expect, Wire.relationshipId(ih, rh))
        val rid = ByteArray(32) { 3 }
        val header = "83" + "01" + "6f" + Wire.PROFILE.toByteArray().hex() + "5820" + rid.hex()
        assertEquals(header, Wire.outerHeader(rid).hex())
        assertEquals("82" + "6e" + "arqs-e2ee.hpke".toByteArray().hex() + header, Wire.hpkeInfo(rid).hex())
    }
}
