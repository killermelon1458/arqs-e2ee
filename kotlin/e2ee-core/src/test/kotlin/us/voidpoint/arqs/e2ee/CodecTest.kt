package us.voidpoint.arqs.e2ee

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import us.voidpoint.arqs.e2ee.internal.CborReader
import us.voidpoint.arqs.e2ee.internal.CborWriter
import us.voidpoint.arqs.e2ee.internal.CodecException
import us.voidpoint.arqs.e2ee.internal.Wire
import java.util.Random

class CodecTest {

    @Test
    fun framingExamplesFromPlan() {
        assertEquals("a10132", Wire.PROTECTED.hex())
        assertEquals("43a10132", CborWriter().bytes(Wire.PROTECTED).toByteArray().hex())
        assertEquals("40", CborWriter().bytes(ByteArray(0)).toByteArray().hex())
        assertEquals("d284", CborWriter().tag(18).array(4).toByteArray().hex())
        assertEquals("846a5369676e61747572653143a10132404100", Wire.sigStructure(byteArrayOf(0)).hex())
        // empty unprotected map as emitted inside COSE_Sign1
        val cose = Wire.encodeCoseSign1(byteArrayOf(0x01), ByteArray(64))
        assertEquals("d28443a10132a04101" + "5840" + "00".repeat(64), cose.hex())
    }

    @Test
    fun shortestHeads() {
        val cases = mapOf(0L to "00", 23L to "17", 24L to "1818", 255L to "18ff", 256L to "190100", 65535L to "19ffff",
            65536L to "1a00010000", 4294967295L to "1affffffff", 4294967296L to "1b0000000100000000")
        for ((v, h) in cases) {
            assertEquals(h, CborWriter().uint(v).toByteArray().hex())
            assertEquals(v, CborReader(hex(h)).readUint())
        }
    }

    private fun rejects(hexIn: String, block: (CborReader) -> Unit) {
        assertThrows(CodecException::class.java) { val r = CborReader(hex(hexIn)); block(r); r.expectEnd() }
    }

    @Test
    fun readerRejectsNoncanonicalAndForbiddenEncodings() {
        rejects("1801") { it.readUint() }            // non-shortest 1-byte
        rejects("190017") { it.readUint() }          // non-shortest 2-byte
        rejects("1a0000ffff") { it.readUint() }      // non-shortest 4-byte
        rejects("1b00000000ffffffff") { it.readUint() }
        rejects("1bffffffffffffffff") { it.readUint() } // >= 2^63 unsupported
        rejects("9f01ff") { it.expectArray(1) }      // indefinite array
        rejects("5f4100ff") { it.readBytes(0, 10) }  // indefinite bstr
        rejects("1c") { it.readUint() }              // reserved ai 28
        rejects("f93c00") { it.readUint() }          // half float
        rejects("fb3ff0000000000000") { it.readUint() } // double
        rejects("f6") { it.readBytes(0, 1) }         // null (detached payload)
        rejects("f5") { it.readUint() }              // true
        rejects("0102") { it.readUint() }            // trailing
        rejects("5820" + "00".repeat(31)) { it.readBytes(0, 64) } // truncated (declared > remaining)
        rejects("5a7fffffff00") { it.readBytes(0, Int.MAX_VALUE) } // huge declared length, no allocation
        rejects("62c328") { it.readText(10) }        // invalid UTF-8
        rejects("63eda080") { it.readText(10) }      // UTF-8 surrogate
        rejects("a10132") { it.expectEmptyMap() }    // non-empty map where {} required
        rejects("d103") { it.expectTag(18) }         // wrong tag
        rejects("4100") { it.readUint() }            // wrong type
    }

    private fun validArtifact(): ByteArray {
        val p = Party()
        return p.e.createInvitation().artifactBytes()
    }

    @Test
    fun coseSign1StrictShape() {
        val art = validArtifact()
        val good = Wire.decodeCoseSign1(art, 4096)
        val payload = good.payload; val sig = good.signature
        fun build(prefix: String, protected: String, unprot: String, pl: String, sg: String) = hex(prefix + protected + unprot + pl + sg)
        val pl = CborWriter().bytes(payload).toByteArray().hex()
        val sg = CborWriter().bytes(sig).toByteArray().hex()
        val bad = listOf(
            "untagged" to build("84", "43a10132", "a0", pl, sg),
            "wrong tag 98" to build("d862" + "84", "43a10132", "a0", pl, sg),
            "alg -8 (EdDSA)" to build("d284", "43a10127", "a0", pl, sg),
            "extra protected header" to build("d284", "46a20132044111", "a0", pl, sg),
            "empty protected" to build("d284", "40", "a0", pl, sg),
            "protected not bstr" to build("d284", "a10132", "a0", pl, sg),
            "unprotected kid" to build("d284", "43a10132", "a10441aa", pl, sg),
            "unprotected duplicate keys" to build("d284", "43a10132", "a201010102", pl, sg),
            "detached payload" to build("d284", "43a10132", "a0", "f6", sg),
            "short signature" to build("d284", "43a10132", "a0", pl, "583f" + "00".repeat(63)),
            "long signature" to build("d284", "43a10132", "a0", pl, "5841" + "00".repeat(65)),
            "3-element array" to build("d283", "43a10132", "a0", pl, ""),
            "trailing byte" to hex(art.hex() + "00"),
        )
        for ((name, b) in bad) {
            assertThrows(CodecException::class.java, { Wire.decodeCoseSign1(b, 4096) }, name)
        }
        // And the engine-level inspection maps these to INVALID_ARTIFACT, never trust.
        val p = Party()
        for ((name, b) in bad) {
            val e = assertThrows(E2eeException::class.java, { p.e.inspectBytes(b) }, name)
            assertEquals(ErrorCategory.INVALID_ARTIFACT, e.category, name)
        }
    }

    @Test
    fun noncanonicalPayloadEncodingsRejected() {
        val inv = Party().e.createInvitation().artifactBytes()
        val c = Wire.decodeCoseSign1(inv, 4096)
        val canonical = c.payload
        // version 1 encoded non-shortest (1801) inside the payload
        val ph = canonical.hex()
        val nonShortVersion = hex(ph.replaceFirst("746174696f6e01", "746174696f6e1801"))
        assertThrows(CodecException::class.java) { Wire.decodePairingPayload(nonShortVersion) }
        val v2 = hex(ph.replaceFirst("746174696f6e01", "746174696f6e02"))
        val e = assertThrows(CodecException::class.java) { Wire.decodePairingPayload(v2) }
        assertEquals(ErrorCategory.UNSUPPORTED_VERSION, e.category)
        // profile list with an unknown profile
        val badProfile = hex(ph.replace(Wire.PROFILE.toByteArray().hex(), "hpke-ed25519.v2".toByteArray().hex()))
        assertEquals(ErrorCategory.UNSUPPORTED_PROFILE, assertThrows(CodecException::class.java) { Wire.decodePairingPayload(badProfile) }.category)
        // two-element profile list
        val twoProfiles = hex(ph.replace("81" + "6f" + Wire.PROFILE.toByteArray().hex(), "82" + ("6f" + Wire.PROFILE.toByteArray().hex()).repeat(2)))
        assertEquals(ErrorCategory.UNSUPPORTED_PROFILE, assertThrows(CodecException::class.java) { Wire.decodePairingPayload(twoProfiles) }.category)
        // identity version 2
        val idv2 = hex(ph.replace("8301" + "5820", "8302" + "5820"))
        assertEquals(ErrorCategory.UNSUPPORTED_VERSION, assertThrows(CodecException::class.java) { Wire.decodePairingPayload(idv2) }.category)
        // invalid context
        val ctxHex = CborWriter().text(CTX).toByteArray().hex()
        val badCtx = hex(ph.replace(ctxHex, CborWriter().text("_" + CTX.substring(1)).toByteArray().hex()))
        assertThrows(CodecException::class.java) { Wire.decodePairingPayload(badCtx) }
        assertArrayEquals(canonical, Wire.decodePairingPayload(canonical).let { canonical })
    }

    @Test
    fun applicationContextRules() {
        for (ok in listOf("a", "A.b-c_d", "0", "x".repeat(128), "com.example.app")) assertTrue(ApplicationContext.isValid(ok), ok)
        for (bad in listOf("", ".a", "-a", "_a", "x".repeat(129), "a b", "a/b", "é", "a\u0000")) {
            assertTrue(!ApplicationContext.isValid(bad), bad)
        }
    }

    @Test
    fun randomGarbageNeverCrashesDecoders() {
        val rnd = Random(1234)
        val p = Party()
        val inv = p.e.createInvitation().artifactBytes()
        repeat(3000) { i ->
            val b = if (i % 2 == 0) ByteArray(rnd.nextInt(200)).also { rnd.nextBytes(it) }
            else inv.copyOf().also { m -> repeat(1 + rnd.nextInt(3)) { m[rnd.nextInt(m.size)] = rnd.nextInt(256).toByte() } }
            try { p.e.inspectBytes(b) } catch (e: E2eeException) { /* expected */ }
            val r = p.e.open(b)
            assertTrue(r.status != OpenResult.Status.VERIFIED)
        }
    }
}
