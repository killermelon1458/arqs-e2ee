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
import us.voidpoint.arqs.e2ee.testing.Fixtures
import us.voidpoint.arqs.e2ee.testing.InMemorySecurityStore
import us.voidpoint.arqs.e2ee.testing.InsecureTestKeyProtector
import us.voidpoint.arqs.e2ee.testing.TestClock
import us.voidpoint.arqs.e2ee.testing.TestInbox
import java.nio.file.Files
import java.nio.file.Paths

class FixtureAndVectorTest {
    private val fixtureFile = Paths.get("../e2ee-cli/fixtures/v1/kotlin-core.json")

    @Test
    fun fixturesAreReproducibleCommittedAndSelfVerifying() {
        val a = Fixtures.generate(); val b = Fixtures.generate()
        assertEquals(a, b)
        if (System.getProperty("arqs.updateFixtures") == "true" || !Files.exists(fixtureFile)) {
            Files.createDirectories(fixtureFile.parent); Files.write(fixtureFile, a.toByteArray())
        }
        assertEquals(a, String(Files.readAllBytes(fixtureFile)), "committed fixture differs from generator output")
        val rep = Fixtures.verify(a)
        assertTrue(rep.ok, rep.failures.toString())
        println("FIXTURE checks passed: " + rep.passed)
    }

    private fun engineFor(root: JsonObject, self: String, peer: String): E2ee {
        val me = root[self].asJsonObject; val other = root[peer].asJsonObject
        fun b(o: JsonObject, k: String) = hex(o[k].asString)
        val ctx = root["context"].asString
        val protector = InsecureTestKeyProtector()
        val plain = byteArrayOf(1) + b(me, "x25519_private") + b(me, "ed25519_seed")
        val store = InMemorySecurityStore()
        store.inTransaction { t ->
            t.writeIdentity(IdentityRecord(ctx, b(me, "x25519_public"), b(me, "ed25519_public"),
                protector.wrap(plain, E2ee.keyAad(ctx, b(me, "x25519_public"), b(me, "ed25519_public"))), 0))
            t.writeRelationship(RelationshipRecord(hex(root["relationship_id"].asString), b(other, "identity_id"),
                b(other, "x25519_public"), b(other, "ed25519_public"), ctx, Wire.PROFILE,
                if (self == "initiator") Role.INITIATOR else Role.RESPONDER, RelationshipState.ACTIVE, 0, 0))
        }
        return E2ee.load(store, protector, E2eeConfig.defaults(), TestClock())
    }

    @Test
    fun productionEngineOpensFixtureEnvelopesAndRejectsNegatives() {
        val root = JsonParser.parseString(Fixtures.generate()).asJsonObject
        val engines = mapOf("responder" to engineFor(root, "responder", "initiator"), "initiator" to engineFor(root, "initiator", "responder"))
        for (me in root["messages"].asJsonArray) {
            val m = me.asJsonObject
            val to = m["direction"].asString.substringAfter("->")
            val r = engines.getValue(to).open(hex(m["envelope"].asString))
            assertEquals(OpenResult.Status.VERIFIED, r.status, m["name"].asString)
            val v = r.verifiedMessage!!
            assertArrayEquals(hex(m["application_payload"].asString), v.payload())
            assertArrayEquals(hex(m["content_digest"].asString), v.contentDigest.toByteArray())
            assertEquals(ReceiveOutcome.ACCEPTED, engines.getValue(to).acceptVerified(v, TestInbox()).outcome)
        }
        val resp = engines.getValue("responder")
        var n = 0
        for (ne in root["negative"].asJsonArray) {
            val o = ne.asJsonObject; val bytes = hex(o["hex"].asString)
            when (o["kind"].asString) {
                "artifact" -> assertTrue(runCatching { resp.inspectBytes(bytes) }.isFailure, o["name"].asString)
                "envelope" -> assertNotEquals(OpenResult.Status.VERIFIED, resp.open(bytes).status, o["name"].asString)
            }
            n++
        }
        assertTrue(n > 30)
        // the fixture invitation itself inspects fine from the responder's engine
        assertTrue(resp.inspect(root["invitation"].asJsonObject["text"].asString) is InspectedInvitation)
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
        val (enc, ct) = Fixtures.deterministicSeal(pkR, info, "pt".toByteArray(), hex(v["ikmE"].asString))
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
