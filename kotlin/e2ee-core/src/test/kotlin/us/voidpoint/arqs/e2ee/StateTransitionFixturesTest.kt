package us.voidpoint.arqs.e2ee

import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestFactory
import org.junit.jupiter.api.fail
import us.voidpoint.arqs.e2ee.internal.Wire
import us.voidpoint.arqs.e2ee.internal.X25519Policy
import us.voidpoint.arqs.e2ee.store.RelationshipState
import us.voidpoint.arqs.e2ee.testing.InMemorySecurityStore
import us.voidpoint.arqs.e2ee.testing.TestClock
import us.voidpoint.arqs.e2ee.testing.TestInbox
import java.nio.file.Files
import java.nio.file.Paths
import java.security.SecureRandom

/**
 * Runs the shared state-transition scenarios (`test-vectors/v1/state-transitions.json`), which the
 * Python implementation runs too (`python/tests/test_state_transitions.py`). Actors are fresh
 * identities; expectations come from the cited specification sections.
 */
class StateTransitionFixturesTest {
    private val doc: JsonObject = JsonParser.parseString(
        String(Files.readAllBytes(Paths.get("../../test-vectors/v1/state-transitions.json")), Charsets.UTF_8),
    ).asJsonObject

    @Test
    fun header() {
        assertEquals("arqs-e2ee-v1/state-transitions/1", doc["schema"].asString)
        val ids = doc["scenarios"].asJsonArray.map { it.asJsonObject["id"].asString }
        assertEquals(ids.size, ids.toSet().size)
    }

    @TestFactory
    fun scenarios(): List<DynamicTest> = doc["scenarios"].asJsonArray.map { el ->
        val sc = el.asJsonObject
        DynamicTest.dynamicTest(sc["id"].asString) { Run(sc).execute() }
    }

    private class Actor(spec: JsonElement, configJson: JsonObject?) {
        val name: String = if (spec.isJsonPrimitive) spec.asString else spec.asJsonObject["name"].asString
        private val require: String? = if (spec.isJsonPrimitive) null else spec.asJsonObject["require"]?.asString
        val config: E2eeConfig = configJson?.get(name)?.asJsonObject?.get("deferral_residence_ms")
            ?.let { E2eeConfig.builder().maxDeferralMillis(it.asLong).build() } ?: E2eeConfig.defaults()
        val party: Party = run {
            while (true) {
                val p = Party(TestClock(T0).also { it.monoNanos = MONO0; it.domain = "boot-1" }, InMemorySecurityStore(), config = config)
                if (require == null) return@run p
                check(require == "ed25519-public-valid-as-x25519") { require }
                if (X25519Policy.isAcceptable(p.e.publicIdentity.ed25519PublicKey())) return@run p
            }
            @Suppress("UNREACHABLE_CODE") error("unreachable")
        }
        val e: E2ee get() = party.e
        val clock: TestClock get() = party.clock
    }

    private class Run(val sc: JsonObject) {
        val actors = LinkedHashMap<String, Actor>().apply {
            for (a in sc["actors"].asJsonArray) Actor(a, sc["config"]?.asJsonObject).let { put(it.name, it) }
        }
        val inv = HashMap<String, Pair<String, CreatedInvitation>>()
        val resp = HashMap<String, String>()
        val rel = HashMap<String, RelationshipId>().apply { put("#unknown", RelationshipId(ByteArray(32))) }
        val msg = HashMap<String, ByteArray>()

        fun e(n: String) = actors.getValue(n).e
        fun bindRel(alias: String?, id: RelationshipId) {
            if (alias == null) return
            rel[alias]?.let { assertEquals(it, id, "relationship alias $alias changed") }
            rel[alias] = id
        }
        fun approval(id: IdentityId, s: JsonObject): PairingApproval =
            s["replace"]?.let { PairingApproval.replacing(id, rel.getValue(it.asString)) } ?: PairingApproval.of(id)

        fun execute() {
            sc["steps"].asJsonArray.forEachIndexed { i, el ->
                val s = el.asJsonObject
                val op = s["op"].asString
                var observed: Map<String, Any?> = emptyMap()
                var error: E2eeException? = null
                try { observed = apply(op, s) } catch (x: E2eeException) { error = x }
                check(s, "step $i $op", observed, error)
            }
        }

        private fun str(s: JsonObject, k: String) = s[k].asString

        fun apply(op: String, s: JsonObject): Map<String, Any?> = when (op) {
            "invite" -> {
                val e = e(str(s, "actor"))
                val c = s["lifetime_ms"]?.let { e.createInvitation(it.asLong) } ?: e.createInvitation()
                s["as"]?.let { inv[it.asString] = str(s, "actor") to c }
                emptyMap()
            }
            "accept" -> {
                val (owner, c) = inv.getValue(str(s, "invitation"))
                val e = e(str(s, "actor"))
                val ii = e.inspect(c.text()) as InspectedInvitation
                val acc = e.acceptInvitation(ii, approval(e(owner).identityId, s))
                resp[str(s, "as")] = acc.responseText()
                bindRel(s["rel"]?.asString, acc.relationshipId)
                emptyMap()
            }
            "complete" -> {
                val e = e(str(s, "actor"))
                val ir = e.inspect(resp.getValue(str(s, "response"))) as InspectedResponse
                val done = e.completePairing(ir, approval(ir.peerIdentityId, s))
                bindRel(s["rel"]?.asString, done.relationshipId)
                emptyMap()
            }
            "pair" -> {
                apply("invite", obj("actor" to str(s, "initiator"), "as" to "#pair"))
                apply("accept", obj("actor" to str(s, "responder"), "invitation" to "#pair", "as" to "#pair"))
                apply("complete", obj("actor" to str(s, "initiator"), "response" to "#pair", "rel" to str(s, "as")))
            }
            "craft-response" -> {
                val (owner, c) = inv.getValue(str(s, "invitation"))
                val enc = e(str(s, "encryption_key_of")).publicIdentity
                val x = if (s["key_type"]?.asString == "ed25519") enc.ed25519PublicKey() else enc.x25519PublicKey()
                val signer = actors.getValue(str(s, "signing_key_of")).party
                val ii = signer.e.inspect(c.text()) as InspectedInvitation
                val payload = Wire.encodeResponsePayload(ii.invitationId.toByteArray(), ii.invitationHash.toByteArray(), CTX, x,
                    signer.e.publicIdentity.ed25519PublicKey())
                resp[str(s, "as")] = ArtifactText.encode(signer.signInner(payload))
                check(owner.isNotEmpty())
                emptyMap()
            }
            "forge-message" -> {
                val snd = actors.getValue(str(s, "from")).party
                val rcp = e(str(s, "to"))
                val inner = Wire.encodeMessagePayload(CTX, random(32), snd.id.raw(), rcp.identityId.raw(), random(16), "spoof".toByteArray())
                msg[str(s, "as")] = encryptTo(rcp.publicIdentity, snd.signInner(inner))
                emptyMap()
            }
            "seal" -> {
                val env = e(str(s, "actor")).seal(rel.getValue(str(s, "rel")), "payload".toByteArray()).envelopeBytes()
                s["as"]?.let { msg[it.asString] = env }
                emptyMap()
            }
            "receive" -> {
                val e = e(str(s, "actor"))
                val env = msg.getValue(str(s, "message"))
                val r = e.open(env)
                when {
                    r.status == OpenResult.Status.VERIFIED -> e.acceptVerified(r.verifiedMessage!!, TestInbox()).let {
                        mapOf("outcome" to it.outcome.name, "category" to it.category?.name)
                    }
                    s["defer"]?.asBoolean == true && r.status == OpenResult.Status.PAIRING_DEFERRED ->
                        when (e.deferredEnvelopes().offer(env, r)) {
                            DeferredEnvelopes.Decision.STORED -> mapOf("outcome" to "PAIRING_DEFERRED", "stored" to "new")
                            DeferredEnvelopes.Decision.ALREADY_STORED -> mapOf("outcome" to "PAIRING_DEFERRED", "stored" to "existing")
                            DeferredEnvelopes.Decision.REJECTED_QUOTA -> mapOf("outcome" to "PERMANENT_REJECT", "category" to "LIMIT_EXCEEDED")
                            else -> mapOf("outcome" to "PERMANENT_REJECT", "category" to "UNKNOWN_PEER")
                        }
                    else -> mapOf("outcome" to r.outcome!!.name, "category" to r.category?.name)
                }
            }
            "reprocess" -> mapOf("outcomes" to e(str(s, "actor")).deferredEnvelopes().reprocess(TestInbox()).map { it.outcome.name }.sorted())
            "deferred" -> mapOf("count" to e(str(s, "actor")).deferredEnvelopes().entries().size)
            "revoke" -> { e(str(s, "actor")).revokeRelationship(rel.getValue(str(s, "rel"))); emptyMap() }
            "relationships" -> {
                val rs = e(str(s, "actor")).relationships()
                val names = rel.entries.associate { (k, v) -> v to k }
                mapOf("states" to rs.associate { (names[it.relationshipId] ?: it.relationshipId.toString()) to it.state.name },
                    "active_count" to rs.count { it.state == RelationshipState.ACTIVE })
            }
            "invitation" -> {
                val id = inv.getValue(str(s, "invitation")).second.invitationId
                mapOf("state" to e(str(s, "actor")).listInvitations().single { it.invitationId == id }.state.name)
            }
            "cancel" -> { e(str(s, "actor")).cancelInvitation(inv.getValue(str(s, "invitation")).second.invitationId); emptyMap() }
            "clock-unreliable" -> { actors.getValue(str(s, "actor")).clock.reliable = false; emptyMap() }
            "clock-ack" -> {
                val a = actors.getValue(str(s, "actor"))
                a.clock.reliable = true
                a.e.acknowledgeClockCorrection()
                emptyMap()
            }
            "advance" -> { clocks(s).forEach { it.advance(s["ms"].asLong) }; emptyMap() }
            "wall" -> { clocks(s).forEach { it.wall += s["ms"].asLong }; emptyMap() }
            "mono" -> { clocks(s).forEach { it.monoNanos += s["ms"].asLong * 1_000_000 }; emptyMap() }
            "restart" -> {
                val a = actors.getValue(str(s, "actor"))
                a.clock.domain = s["domain"].takeUnless { it.isJsonNull }?.asString
                a.clock.monoNanos = MONO0
                a.party.reload()
                emptyMap()
            }
            else -> fail("unknown op $op")
        }

        private fun clocks(s: JsonObject): List<TestClock> =
            (s["actors"]?.asJsonArray?.map { it.asString } ?: actors.keys.toList()).map { actors.getValue(it).clock }

        private fun check(s: JsonObject, where: String, observed: Map<String, Any?>, error: E2eeException?) {
            val exp = s["expect"]?.asJsonObject ?: JsonObject()
            val wantOk = exp["ok"]?.asBoolean ?: true
            if (error != null) {
                assertTrue(!wantOk, "$where: unexpected error ${error.category}: ${error.message}")
                val cats = exp["category"].asJsonArray.map { it.asString }
                assertTrue(error.category.name in cats, "$where: category ${error.category} not in $cats")
                return
            }
            assertTrue(wantOk, "$where: expected failure ${exp["category"]}, operation succeeded")
            for ((k, v) in exp.entrySet()) when (k) {
                "ok" -> Unit
                "category" -> assertTrue(observed["category"] in v.asJsonArray.map { it.asString },
                    "$where: category ${observed["category"]} not in $v")
                "states" -> {
                    @Suppress("UNCHECKED_CAST") val got = observed["states"] as Map<String, String>
                    for ((alias, st) in v.asJsonObject.entrySet()) assertEquals(st.asString, got[alias], "$where: $alias")
                }
                "outcomes" -> assertEquals(v.asJsonArray.map { it.asString }.sorted(), observed["outcomes"], "$where: outcomes")
                "count", "active_count" -> assertEquals(v.asInt, observed[k], "$where: $k")
                else -> assertEquals(v.asString, observed[k], "$where: $k")
            }
        }
    }

    companion object {
        const val T0 = 1_800_000_000_000L
        const val MONO0 = 1_000_000_000L
        private val rng = SecureRandom()
        fun random(n: Int) = ByteArray(n).also { rng.nextBytes(it) }
        fun obj(vararg kv: Pair<String, String>) = JsonObject().apply { kv.forEach { (k, v) -> addProperty(k, v) } }
    }
}
