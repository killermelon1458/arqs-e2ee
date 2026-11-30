package us.voidpoint.arqs.e2ee

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import us.voidpoint.arqs.e2ee.codec.WireCodec
import us.voidpoint.arqs.e2ee.internal.Crypto
import us.voidpoint.arqs.e2ee.internal.Wire
import us.voidpoint.arqs.e2ee.internal.X25519Policy
import us.voidpoint.arqs.e2ee.store.IdentityRecord
import us.voidpoint.arqs.e2ee.store.RelationshipRecord
import us.voidpoint.arqs.e2ee.store.RelationshipState
import us.voidpoint.arqs.e2ee.store.Role
import us.voidpoint.arqs.e2ee.testing.SchemaFixtures
import us.voidpoint.arqs.e2ee.testing.SchemaVectors
import us.voidpoint.arqs.e2ee.testing.VectorSupport
import org.junit.jupiter.api.Assumptions.assumeTrue
import java.nio.file.Path
import us.voidpoint.arqs.e2ee.testing.InMemorySecurityStore
import us.voidpoint.arqs.e2ee.testing.InsecureTestKeyProtector
import us.voidpoint.arqs.e2ee.testing.TestClock
import us.voidpoint.arqs.e2ee.testing.TestInbox
import java.nio.file.Files
import java.nio.file.Paths

class FixtureAndVectorTest {
    private val tv = Paths.get("../../test-vectors/v1").toAbsolutePath().normalize()
    private val generatedDir = tv.resolve("generated/kotlin")

    @Test
    fun kotlinGeneratedFixturesAreReproducibleAndCommitted() {
        val a = SchemaFixtures.generate(); val b = SchemaFixtures.generate()
        assertEquals(a, b)
        if (System.getProperty("arqs.updateFixtures") == "true" || !Files.exists(generatedDir.resolve("valid.json"))) SchemaFixtures.write(generatedDir)
        for ((name, text) in a) {
            assertEquals(text, String(Files.readAllBytes(generatedDir.resolve(name))), "committed $name differs from generator output (run :e2ee-testing:generateFixtures)")
        }
    }

    @Test
    fun kotlinValidSetEqualsSpecCorpusValidSet() {
        // Same SCHEMA seed labels => every derived value must agree with the independent spec generator.
        fun strip(o: JsonObject) = o.deepCopy().apply { remove("generator") }
        val ours = JsonParser.parseString(SchemaFixtures.generate().getValue("valid.json")).asJsonObject
        val spec = JsonParser.parseString(String(Files.readAllBytes(tv.resolve("valid.json")))).asJsonObject
        for (k in spec.keySet() - "generator") assertEquals(spec[k], ours[k], "valid.json field $k")
        assertEquals(strip(spec), strip(ours))
    }

    private fun verify(dir: Path): SchemaVectors.Summary {
        val s = SchemaVectors.verifyDirectory(dir)
        println("VERIFY-VECTORS $dir: passed=${s.passed} failed=${s.failed} files=${s.files} skipped=${s.skipped}")
        s.categoryHintMismatches.forEach { println("  hint: $it") }
        s.failures.forEach { println("  FAIL: $it") }
        return s
    }

    @Test
    fun specCorpusPassesProductionVerifier() {
        val s = verify(tv)
        assertEquals(SchemaVectors.RECOGNISED.sorted(), s.files.sorted())
        assertTrue(s.ok, s.failures.joinToString("\n"))
    }

    @Test
    fun kotlinGeneratedCorpusPassesProductionVerifier() {
        val s = verify(generatedDir)
        assertTrue(s.ok, s.failures.joinToString("\n"))
    }

    @Test
    fun pythonGeneratedCorpusIfPresent() {
        val py = tv.resolve("generated/python")
        assumeTrue(Files.isDirectory(py), "no test-vectors/v1/generated/python yet")
        val s = verify(py)
        assertTrue(s.ok, s.failures.joinToString("\n"))
    }

    @Test
    fun rfc8032VectorsThroughProductionVerifier() {
        val arr = JsonParser.parseString(javaClass.getResource("/vectors/rfc8032-ed25519.json")!!.readText()).asJsonArray
        for (t in arr) {
            val o = t.asJsonObject
            val pk = hex(o["public"].asString); val m = hex(o["message"].asString); val sig = hex(o["signature"].asString)
            assertTrue(WireCodec.verifyEd25519(pk, m, sig), o["name"].asString)
            assertTrue(!WireCodec.verifyEd25519(pk, m + byteArrayOf(0), sig))
        }
    }

    @Test
    fun rfc9180KeysThroughProductionOpenWithEmptyAad() {
        val v = JsonParser.parseString(javaClass.getResource("/vectors/rfc9180-base-x25519-sha256-aes256gcm.json")!!.readText()).asJsonArray[0].asJsonObject
        val skR = hex(v["skRm"].asString); val pkR = hex(v["pkRm"].asString)
        val keys = Crypto.LocalKeys.fromPrivate(skR, ByteArray(32) { 1 })
        assertArrayEquals(pkR, keys.x25519Public)
        val info = Wire.hpkeInfo(ByteArray(32) { 9 })
        val (enc, ct) = VectorSupport.deterministicSeal(pkR, info, "pt".toByteArray(), hex(v["ikmE"].asString))
        assertArrayEquals(hex(v["enc"].asString), enc) // same ephemeral key as the RFC vector
        assertArrayEquals("pt".toByteArray(), keys.hpkeOpen(enc + ct, info))
        assertEquals(null, keys.hpkeOpen(enc + ct, Wire.hpkeInfo(ByteArray(32))))
    }

    @Test
    fun wycheproofX25519ConsistentWithPolicy() {
        val root = JsonParser.parseString(javaClass.getResource("/vectors/x25519_test.json")!!.readText()).asJsonObject
        var checked = 0; var rejectedByPolicy = 0
        for (g in root["testGroups"].asJsonArray) for (t in g.asJsonObject["tests"].asJsonArray) {
            val o = t.asJsonObject
            val pub = hex(o["public"].asString); val priv = hex(o["private"].asString); val shared = hex(o["shared"].asString)
            if (pub.size != 32 || priv.size != 32) continue
            if (shared.all { it.toInt() == 0 }) assertTrue(!X25519Policy.isAcceptable(pub), "tc " + o["tcId"])
            if (X25519Policy.isAcceptable(pub)) {
                assertArrayEquals(shared, com.google.crypto.tink.subtle.X25519.computeSharedSecret(priv, pub), "tc " + o["tcId"])
                checked++
            } else rejectedByPolicy++
        }
        println("WYCHEPROOF x25519: accepted-and-matching=$checked rejected-by-policy=$rejectedByPolicy")
        assertTrue(checked > 100)
    }
}
