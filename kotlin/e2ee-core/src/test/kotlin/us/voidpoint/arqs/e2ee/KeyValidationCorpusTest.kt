package us.voidpoint.arqs.e2ee

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import us.voidpoint.arqs.e2ee.internal.Crypto
import us.voidpoint.arqs.e2ee.internal.Ed25519Policy
import us.voidpoint.arqs.e2ee.internal.Wire
import us.voidpoint.arqs.e2ee.internal.X25519Policy
import java.nio.file.Files
import java.nio.file.Paths

/**
 * Executes ALL of `test-vectors/v1/key-validation.json` (PROTOCOL_V1.md §5.1) against the production
 * verification paths: the predicates themselves, identity import through `inspectBytes`
 * (X25519 and Ed25519 identity keys), HPKE `enc` handling through `open`, and every signature
 * verification (`Crypto.ed25519Verify`, used for artifacts and pinned-key message verification),
 * plus the cross-reference sets (speccheck, Wycheproof x25519 and ed25519).
 */
class KeyValidationCorpusTest {
    private val kv: JsonObject = JsonParser.parseString(
        String(Files.readAllBytes(Paths.get("../../test-vectors/v1/key-validation.json"))),
    ).asJsonObject

    private fun entries(k: String) = kv[k].asJsonArray.map { it.asJsonObject }
    private fun accept(o: JsonObject, key: String = "expected") = when (o[key].asString) {
        "accept" -> true; "reject" -> false; else -> error("bad expectation")
    }

    @Test
    fun x25519PredicateAndIdentityImportAndHpkeEnc() {
        val pr = pair(Party(), Party())
        val signer = pr.a
        val good = pr.a.e.seal(pr.relationshipId, "kv".toByteArray()).envelopeBytes()
        val env = Wire.decodeEnvelope(good, Int.MAX_VALUE - 1)
        var n = 0
        for (e in entries("x25519_public")) {
            val id = e["id"].asString; val u = hex(e["public"].asString); val want = accept(e)
            assertEquals(want, X25519Policy.isAcceptable(u), "predicate $id")
            // identity import: correctly self-signed invitation carrying this X25519 key
            val payload = Wire.encodeInvitationPayload(ByteArray(32) { 7 }, CTX, u, signer.e.publicIdentity.ed25519PublicKey())
            val inv = signer.signInner(payload)
            val r = runCatching { pr.b.e.inspectBytes(inv) }
            if (want) assertTrue(r.isSuccess, "import must accept $id: ${r.exceptionOrNull()}")
            else assertEquals(ErrorCategory.INVALID_KEY, (r.exceptionOrNull() as E2eeException).category, "import $id")
            // HPKE enc: same envelope with enc replaced; rejected entries never reach the provider
            val bad = Wire.encodeEnvelope(env.recipientId, u + env.encAndCt.copyOfRange(32, env.encAndCt.size))
            val o = pr.b.e.open(bad)
            assertEquals(OpenResult.Status.PERMANENT_REJECT, o.status, "enc $id")
            assertEquals(if (want) ErrorCategory.DECRYPTION_FAILED else ErrorCategory.INVALID_KEY, o.category, "enc $id")
            n++
        }
        assertEquals(kv["counts"].asJsonObject["x25519_public"].asJsonObject["total"].asInt, n)
        assertEquals(OpenResult.Status.VERIFIED, pr.b.e.open(good).status)
    }

    @Test
    fun ed25519PublicKeyPredicateAndIdentityImport() {
        val a = Party(); val b = Party()
        var n = 0
        for (e in entries("ed25519_public")) {
            val id = e["id"].asString; val pk = hex(e["public"].asString); val want = accept(e)
            assertEquals(want, Ed25519Policy.isAcceptablePoint(pk), "predicate $id")
            assertEquals(want, Wire.isAcceptableIdentityKeys(a.e.publicIdentity.x25519PublicKey(), pk), "identity keys $id")
            // import: the key check runs before (and independently of) the self-signature
            val inv = a.signInner(Wire.encodeInvitationPayload(ByteArray(32) { 3 }, CTX, a.e.publicIdentity.x25519PublicKey(), pk))
            val cat = (runCatching { b.e.inspectBytes(inv) }.exceptionOrNull() as E2eeException).category
            assertEquals(if (want) ErrorCategory.INVALID_SIGNATURE else ErrorCategory.INVALID_KEY, cat, "import $id")
            n++
        }
        assertEquals(51, n)
        // the must-accept mixed-order entry exists and is accepted
        assertTrue(entries("ed25519_public").any { it["id"].asString == "ed25519-pk-mixed-order" && accept(it) })
    }

    @Test
    fun ed25519SignaturesIncludingMixedOrderAndCofactoredOnly() {
        var n = 0
        for (e in entries("ed25519_signature")) {
            val id = e["id"].asString
            val got = Crypto.ed25519Verify(hex(e["public"].asString), hex(e["message"].asString), hex(e["signature"].asString))
            assertEquals(accept(e), got, "signature $id")
            n++
        }
        assertEquals(44, n)
        val ids = entries("ed25519_signature").associateBy { it["id"].asString }
        for (must in listOf("ed25519-sig-mixed-order-A-cofactorless-valid", "ed25519-sig-mixed-order-A-and-R-cancel")) assertTrue(accept(ids.getValue(must)))
        for (must in listOf("ed25519-sig-mixed-order-A-cofactored-only", "ed25519-sig-mixed-order-R-cofactored-only")) assertTrue(!accept(ids.getValue(must)))
    }

    @Test
    fun crossReferenceSpeccheckAndWycheproof() {
        val xr = kv["cross_reference"].asJsonObject
        for (e in xr["ed25519_speccheck"].asJsonArray.map { it.asJsonObject }) {
            assertEquals(accept(e, "v1_expected"),
                Crypto.ed25519Verify(hex(e["public"].asString), hex(e["message"].asString), hex(e["signature"].asString)), "speccheck " + e["case"])
        }
        for (e in xr["wycheproof_x25519"].asJsonArray.map { it.asJsonObject }) {
            assertEquals(accept(e, "v1_expected"), X25519Policy.isAcceptable(hex(e["public"].asString)), "wycheproof x25519 tc " + e["tcId"])
        }
        // join the ed25519 cross-reference with the Wycheproof file (message/signature live there)
        val wy = JsonParser.parseString(javaClass.getResource("/vectors/ed25519_test.json")!!.readText()).asJsonObject
        val tests = HashMap<Int, Pair<String, JsonObject>>()
        for (g in wy["testGroups"].asJsonArray) {
            val pk = g.asJsonObject["publicKey"].asJsonObject["pk"].asString
            for (t in g.asJsonObject["tests"].asJsonArray) tests[t.asJsonObject["tcId"].asInt] = pk to t.asJsonObject
        }
        var n = 0
        for (e in xr["wycheproof_ed25519"].asJsonArray.map { it.asJsonObject }) {
            val (pk, t) = tests.getValue(e["tcId"].asInt)
            assertEquals(e["public"].asString, pk, "same Wycheproof revision, tc " + e["tcId"])
            assertEquals(accept(e, "v1_expected"), Crypto.ed25519Verify(hex(pk), hex(t["msg"].asString), hex(t["sig"].asString)), "wycheproof ed25519 tc " + e["tcId"])
            n++
        }
        assertEquals(210, n)
    }
}
