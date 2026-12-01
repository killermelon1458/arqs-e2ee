package us.voidpoint.arqs.e2ee.testing

import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.X25519
import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import us.voidpoint.arqs.e2ee.ArtifactText
import us.voidpoint.arqs.e2ee.E2ee
import us.voidpoint.arqs.e2ee.E2eeException
import us.voidpoint.arqs.e2ee.ErrorCategory
import us.voidpoint.arqs.e2ee.IdentityId
import us.voidpoint.arqs.e2ee.InspectedInvitation
import us.voidpoint.arqs.e2ee.InspectedResponse
import us.voidpoint.arqs.e2ee.OpenResult
import us.voidpoint.arqs.e2ee.PairingApproval
import us.voidpoint.arqs.e2ee.ReceiveOutcome
import us.voidpoint.arqs.e2ee.RelationshipId
import us.voidpoint.arqs.e2ee.codec.WireCodec
import us.voidpoint.arqs.e2ee.testing.VectorSupport.hex
import us.voidpoint.arqs.e2ee.testing.VectorSupport.unhex
import java.nio.file.Files
import java.nio.file.Path

/**
 * TEST-ONLY verifier for fixture files conforming to `test-vectors/v1/SCHEMA.md`
 * (INTEROP_CLI.md `verify-vectors`). Artifact, envelope and sequence cases are executed by the
 * PRODUCTION engine ([E2ee]) on in-memory stores materialised from the named receiver states
 * ([FixtureReceivers]); key-validation entries are evaluated with the production §5.1 predicates
 * ([WireCodec.isAcceptableX25519], [WireCodec.isAcceptableEd25519Point], [WireCodec.verifyEd25519]).
 * Normative expectations (`expected.outcome`, `expected.result`, key-validation `expected`) must
 * match exactly; `category_hint` mismatches are only reported.
 */
public object SchemaVectors {
    public val RECOGNISED: List<String> = listOf(
        "valid.json", "negative-artifacts.json", "negative-text.json", "negative-envelopes.json", "sequences.json", "key-validation.json",
    )

    public class Summary internal constructor(
        public val passed: Int,
        public val failed: Int,
        public val files: List<String>,
        public val skipped: List<String>,
        public val failures: List<String>,
        public val categoryHintMismatches: List<String>,
        /** Informative observations that are not failures (e.g. SCHEMA/INTEROP_CLI inspection conflicts). */
        public val notes: List<String>,
    ) {
        /** INTEROP_CLI: success iff nothing failed and at least one recognised file was processed. */
        public val ok: Boolean get() = failed == 0 && files.isNotEmpty()

        public fun toJson(): JsonObject = JsonObject().apply {
            addProperty("passed", passed); addProperty("failed", failed)
            add("files", JsonArray().also { a -> files.forEach(a::add) })
            add("skipped", JsonArray().also { a -> skipped.forEach(a::add) })
            add("failures", JsonArray().also { a -> failures.forEach(a::add) })
            add("category_hint_mismatches", JsonArray().also { a -> categoryHintMismatches.forEach(a::add) })
            add("notes", JsonArray().also { a -> notes.forEach(a::add) })
        }

        override fun toString(): String = GsonBuilder().disableHtmlEscaping().create().toJson(toJson())
    }

    private class Collector(val file: String) {
        var passed = 0
        val failures = ArrayList<String>()
        val hints = ArrayList<String>()
        val notes = ArrayList<String>()

        fun pass() { passed++ }
        fun fail(id: String, msg: String) { failures += "$file: $id: $msg" }

        /** Runs one unit check; exceptions count as failures. */
        fun check(id: String, block: () -> Unit) {
            try { block(); passed++ } catch (e: CheckFailure) { fail(id, e.message ?: "failed") } catch (e: Exception) {
                fail(id, e.javaClass.simpleName + ": " + e.message)
            }
        }

        fun hint(id: String, category: ErrorCategory?, expected: JsonObject) {
            val h = expected["category_hint"]?.asJsonArray?.map { it.asString } ?: return
            if (h.isEmpty() || category == null) return
            if (category.name !in h) hints += "$file: $id: category ${category.name} not in hint $h"
        }
    }

    private class CheckFailure(msg: String) : Exception(msg)
    private fun ensure(cond: Boolean, msg: () -> String) { if (!cond) throw CheckFailure(msg()) }
    private fun eqHex(what: String, expected: String, actual: ByteArray) =
        ensure(expected == hex(actual)) { "$what mismatch: expected $expected, got ${hex(actual)}" }

    /** Processes every recognised file directly inside [dir]; everything else is reported as skipped. */
    @JvmStatic
    public fun verifyDirectory(dir: Path): Summary {
        val entries: List<String> = Files.list(dir).use { s -> s.iterator().asSequence().map { p: Path -> p.fileName.toString() }.sorted().toList() }
        val present = entries.filter { it in RECOGNISED }
        val skipped = entries.filter { it !in RECOGNISED }.map { if (Files.isDirectory(dir.resolve(it))) "$it/" else it }
        val docs = present.associateWith { JsonParser.parseString(String(Files.readAllBytes(dir.resolve(it)), Charsets.UTF_8)).asJsonObject }
        return verifyDocuments(docs, skipped)
    }

    /** Verifies already-parsed documents keyed by their recognised file name. */
    @JvmStatic
    @JvmOverloads
    public fun verifyDocuments(docs: Map<String, JsonObject>, skipped: List<String> = emptyList()): Summary {
        val valid = docs["valid.json"]
        val cols = ArrayList<Collector>()
        for (name in RECOGNISED) {
            val doc = docs[name] ?: continue
            val c = Collector(name); cols += c
            try {
                when (name) {
                    "valid.json" -> verifyValid(doc, c)
                    "key-validation.json" -> verifyKeyValidation(doc, c)
                    "sequences.json" -> if (valid == null) c.fail("*", "valid.json is required to resolve sequences") else verifySequences(doc, valid, c)
                    else -> if (valid == null) c.fail("*", "valid.json is required for receiver states") else verifyCases(doc, valid, c)
                }
            } catch (e: Exception) {
                c.fail("*", "file not fully processed: " + e.javaClass.simpleName + ": " + e.message)
            }
        }
        return Summary(cols.sumOf { it.passed }, cols.sumOf { it.failures.size }, cols.map { it.file }, skipped,
            cols.flatMap { it.failures }, cols.flatMap { it.hints }, cols.flatMap { it.notes })
    }

    // ================================================================== valid.json

    private fun tstr(s: String): ByteArray {
        val b = s.toByteArray(Charsets.UTF_8)
        require(b.size < 256)
        return (if (b.size < 24) byteArrayOf((0x60 or b.size).toByte()) else byteArrayOf(0x78, b.size.toByte())) + b
    }
    private fun bstr32(b: ByteArray): ByteArray { require(b.size == 32); return byteArrayOf(0x58, 0x20) + b }

    private fun verifyValid(v: JsonObject, c: Collector) {
        fun o(vararg path: String): JsonObject { var x: JsonObject = v; for (p in path) x = x[p].asJsonObject; return x }
        fun b(x: JsonObject, k: String) = unhex(x[k].asString)
        val ctx = v["context"].asString
        val ids = o("identities")
        for ((n, e) in ids.entrySet()) {
            val i = e.asJsonObject
            c.check("identity $n") {
                ensure(i["context"].asString == ctx) { "context" }
                eqHex("x25519_public", i["x25519_public"].asString, X25519.publicFromPrivate(b(i, "x25519_private")))
                eqHex("ed25519_public", i["ed25519_public"].asString, Ed25519Sign.KeyPair.newKeyPairFromSeed(b(i, "ed25519_private_seed")).publicKey)
                val ident = WireCodec.encodeIdentity(b(i, "x25519_public"), b(i, "ed25519_public"))
                eqHex("identity_cbor", i["identity_cbor"].asString, ident)
                eqHex("identity_hash_input", i["identity_hash_input"].asString, byteArrayOf(0x83.toByte()) + tstr("arqs-e2ee.identity") + byteArrayOf(1) + ident)
                eqHex("identity_id", i["identity_id"].asString, WireCodec.identityId(b(i, "x25519_public"), b(i, "ed25519_public")))
                eqHex("identity_id = H(hash input)", i["identity_id"].asString, WireCodec.sha256(b(i, "identity_hash_input")))
                ensure(WireCodec.isAcceptableX25519(b(i, "x25519_public")) && WireCodec.isAcceptableEd25519Point(b(i, "ed25519_public"))) { "keys fail §5.1" }
            }
        }
        fun idj(n: String) = ids[n].asJsonObject

        fun signed(id: String, s: JsonObject, signer: String, payload: ByteArray) = c.check(id) {
            val sj = idj(signer)
            ensure(s["protected"].asString == "a10132" && s["unprotected"].asString == "a0" && s["external_aad"].asString == "") { "fixed header fields" }
            eqHex("payload_cbor", s["payload_cbor"].asString, payload)
            val sig = WireCodec.sigStructure(payload)
            eqHex("sig_structure", s["sig_structure"].asString, sig)
            eqHex("signature (deterministic Ed25519)", s["signature"].asString, Ed25519Sign(b(sj, "ed25519_private_seed")).sign(sig))
            ensure(WireCodec.verifyEd25519(b(sj, "ed25519_public"), sig, b(s, "signature"))) { "signature does not verify under §5.1" }
            val bytes = WireCodec.coseSign1(payload, b(s, "signature"))
            eqHex("signed_bytes", s["signed_bytes"].asString, bytes)
            eqHex("sha256", s["sha256"].asString, WireCodec.sha256(bytes))
            s["text"]?.let { t ->
                ensure(ArtifactText.encode(bytes) == t.asString) { "text encoding" }
                ensure(ArtifactText.decode(t.asString).contentEquals(bytes)) { "text decoding" }
            }
        }
        fun invPayload(inv: JsonObject, owner: String) =
            WireCodec.invitationPayload(b(inv, "invitation_id"), ctx, b(idj(owner), "x25519_public"), b(idj(owner), "ed25519_public"))
        fun respPayload(invId: ByteArray, invHash: ByteArray, responder: String) =
            WireCodec.responsePayload(invId, invHash, ctx, b(idj(responder), "x25519_public"), b(idj(responder), "ed25519_public"))

        val inv = o("invitation"); val resp = o("response"); val rel = o("relationship")
        val ini = inv["initiator"].asString; val res = resp["responder"].asString
        signed("invitation", inv, ini, invPayload(inv, ini))
        c.check("invitation hash") { ensure(inv["invitation_hash"].asString == inv["sha256"].asString) { "invitation_hash != sha256" } }
        signed("response", resp, res, respPayload(b(inv, "invitation_id"), b(inv, "sha256"), res))
        c.check("response hashes") {
            ensure(resp["invitation_hash"].asString == inv["sha256"].asString) { "response.invitation_hash" }
            ensure(resp["response_hash"].asString == resp["sha256"].asString) { "response_hash" }
            ensure(resp["invitation_id"].asString == inv["invitation_id"].asString) { "response.invitation_id" }
        }
        c.check("relationship") {
            val hi = byteArrayOf(0x84.toByte()) + tstr("arqs-e2ee.relationship") + byteArrayOf(1) + bstr32(b(inv, "sha256")) + bstr32(b(resp, "sha256"))
            eqHex("hash_input", rel["hash_input"].asString, hi)
            eqHex("relationship_id", rel["relationship_id"].asString, WireCodec.relationshipId(b(inv, "sha256"), b(resp, "sha256")))
            eqHex("relationship_id = H(hash_input)", rel["relationship_id"].asString, WireCodec.sha256(hi))
            ensure(rel["profile"].asString == WireCodec.PROFILE) { "profile" }
        }
        val r2 = o("relationship_2"); val r2i = r2["invitation"].asJsonObject; val r2r = r2["response"].asJsonObject
        signed("relationship_2.invitation", r2i, r2["initiator"].asString, invPayload(r2i, r2["initiator"].asString))
        signed("relationship_2.response", r2r, r2["responder"].asString, respPayload(b(r2i, "invitation_id"), b(r2i, "sha256"), r2["responder"].asString))
        c.check("relationship_2 id") { eqHex("relationship_id", r2["relationship_id"].asString, WireCodec.relationshipId(b(r2i, "sha256"), b(r2r, "sha256"))) }
        for ((owner, e) in o("pending_invitations").entrySet()) signed("pending_invitations.$owner", e.asJsonObject, owner, invPayload(e.asJsonObject, owner))
        for ((n, e) in o("extra_artifacts").entrySet()) {
            val x = e.asJsonObject
            signed("extra_artifacts.$n", x, x["responder"].asString, respPayload(b(x, "invitation_id"), b(inv, "sha256"), x["responder"].asString))
        }

        val receivers = FixtureReceivers(v)
        val messages = v["messages"].asJsonArray.mapIndexed { i, m -> "messages[$i]" to m.asJsonObject } +
            o("extra_messages").entrySet().map { "extra_messages.${it.key}" to it.value.asJsonObject }
        val rels = mapOf(rel["relationship_id"].asString to "valid.relationship", r2["relationship_id"].asString to "valid.relationship_2")
        for ((name, m) in messages) {
            val s = m["sender"].asString; val r = m["recipient"].asString
            val sj = idj(s); val rj = idj(r)
            val relId = b(m, "relationship_id")
            c.check("$name derivations") {
                ensure(hex(relId) in rels) { "relationship_id is neither valid relationship" }
                val inner = WireCodec.messagePayload(ctx, relId, b(sj, "identity_id"), b(rj, "identity_id"), b(m, "message_id"), b(m, "application_payload"))
                eqHex("inner_message_cbor", m["inner_message_cbor"].asString, inner)
                eqHex("outer_header_cbor", m["outer_header_cbor"].asString, WireCodec.outerHeader(b(rj, "identity_id")))
                eqHex("hpke_info", m["hpke_info"].asString, WireCodec.hpkeInfo(b(rj, "identity_id")))
                ensure(m["hpke_aad"].asString == "") { "hpke_aad must be empty" }
                val suite = m["hpke_suite"].asJsonObject
                ensure(suite["mode"].asInt == 0 && suite["kem_id"].asInt == 0x20 && suite["kdf_id"].asInt == 1 && suite["aead_id"].asInt == 2) { "hpke_suite" }
                val (skE, pkE) = VectorSupport.deriveEphemeral(b(m, "hpke_ikm_e"))
                eqHex("hpke_sk_e", m["hpke_sk_e"].asString, skE); eqHex("hpke_pk_e", m["hpke_pk_e"].asString, pkE)
                ensure(m["enc"].asString == m["hpke_pk_e"].asString) { "enc != pk_e" }
                val signedBytes = b(m["signed_message"].asJsonObject, "signed_bytes")
                val (enc, ct) = VectorSupport.deterministicSeal(b(rj, "x25519_public"), b(m, "hpke_info"), signedBytes, b(m, "hpke_ikm_e"))
                eqHex("enc", m["enc"].asString, enc); eqHex("ct", m["ct"].asString, ct)
                eqHex("enc_and_ct", m["enc_and_ct"].asString, enc + ct)
                val env = WireCodec.envelope(b(rj, "identity_id"), enc + ct)
                eqHex("envelope", m["envelope"].asString, env)
                eqHex("envelope_sha256", m["envelope_sha256"].asString, WireCodec.sha256(env))
                val rk = m["replay_key"].asJsonObject
                ensure(rk["local_identity_id"].asString == rj["identity_id"].asString && rk["relationship_id"].asString == m["relationship_id"].asString &&
                    rk["sender_identity_id"].asString == sj["identity_id"].asString && rk["message_id"].asString == m["message_id"].asString) { "replay_key" }
                eqHex("replay_digest", m["replay_digest"].asString, WireCodec.sha256(inner))
            }
            signed("$name signed_message", m["signed_message"].asJsonObject, s, b(m, "inner_message_cbor"))
            c.check("$name production open + accept") {
                val state = if (rels[hex(relId)] == "valid.relationship_2") "B-two-relationships" else "paired"
                val rcv = receivers.receiver(r, state)
                val res0 = rcv.engine.open(b(m, "envelope"))
                ensure(res0.status == OpenResult.Status.VERIFIED) { "open: ${res0.status} ${res0.category}" }
                val vm = res0.verifiedMessage!!
                eqHex("payload", m["application_payload"].asString, vm.payload())
                eqHex("content digest", m["replay_digest"].asString, vm.contentDigest.toByteArray())
                ensure(vm.relationshipId.toHex() == m["relationship_id"].asString && vm.senderIdentityId.toHex() == sj["identity_id"].asString &&
                    vm.messageId.toHex() == m["message_id"].asString) { "verified replay key" }
                val a = rcv.engine.acceptVerified(vm, TestInbox())
                ensure(a.outcome == ReceiveOutcome.ACCEPTED) { "accept: ${a.outcome} ${a.category}" }
            }
        }
        c.check("framing_checks") {
            val f = o("framing_checks")
            ensure(f["protected_header_cbor"].asString == "a10132" && f["protected_as_bstr"].asString == "43a10132" &&
                f["empty_external_aad"].asString == "40" && f["empty_unprotected_map"].asString == "a0" && f["tag18_array4_prefix"].asString == "d284") { "constants" }
            eqHex("sig_structure_synthetic", f["sig_structure_synthetic"].asString, WireCodec.sigStructure(byteArrayOf(0)))
        }
        // Production pairing state machines reproduce the deterministic transcript.
        c.check("production accept-invitation reproduces valid.response") {
            val bRecv = receivers.receiver(res, "$res-fresh")
            val ii = bRecv.engine.inspect(inv["text"].asString) as InspectedInvitation
            ensure(ii.peerIdentityId.toHex() == idj(ini)["identity_id"].asString && ii.invitationId.toHex() == inv["invitation_id"].asString) { "inspect" }
            val acc = bRecv.engine.acceptInvitation(ii, PairingApproval.of(ii.peerIdentityId))
            eqHex("response bytes", resp["signed_bytes"].asString, acc.responseBytes())
            ensure(acc.relationshipId.toHex() == rel["relationship_id"].asString) { "relationship id" }
            val acc2 = bRecv.engine.acceptInvitation(ii, PairingApproval.of(ii.peerIdentityId))
            ensure(acc2.retried && acc2.responseBytes().contentEquals(acc.responseBytes())) { "retry returns stored bytes" }
            val ii2 = bRecv.engine.inspectBytes(b(r2i, "signed_bytes")) as InspectedInvitation
            val acc3 = bRecv.engine.acceptInvitation(ii2, PairingApproval.of(ii2.peerIdentityId))
            eqHex("relationship_2 response", r2r["signed_bytes"].asString, acc3.responseBytes())
            ensure(acc3.relationshipId.toHex() == r2["relationship_id"].asString) { "relationship_2 id" }
        }
        c.check("production complete-pairing reproduces valid.relationship") {
            val aRecv = receivers.receiver(ini, "$ini-pending")
            val ir = aRecv.engine.inspect(resp["text"].asString) as InspectedResponse
            val done = aRecv.engine.completePairing(ir, PairingApproval.of(ir.peerIdentityId))
            ensure(done.relationshipId.toHex() == rel["relationship_id"].asString && ir.peerIdentityId.toHex() == idj(res)["identity_id"].asString) { "relationship" }
            for ((owner, e) in o("pending_invitations").entrySet()) {
                val pi = aRecv.engine.inspect(e.asJsonObject["text"].asString) as InspectedInvitation
                ensure(pi.peerIdentityId.toHex() == idj(owner)["identity_id"].asString) { "pending invitation $owner" }
            }
            for ((_, e) in o("extra_artifacts").entrySet()) {
                val x = e.asJsonObject
                val er = aRecv.engine.inspectBytes(b(x, "signed_bytes")) as InspectedResponse
                ensure(er.peerIdentityId.toHex() == idj(x["responder"].asString)["identity_id"].asString) { "extra artifact" }
            }
        }
    }

    // ================================================================== case files

    private class Got(val result: String, val category: ErrorCategory?, val bytes: ByteArray? = null)

    private fun reject(e: E2eeException) = Got("reject", e.category)

    /** Strict read-only inspection by the receiver (no state change), as the artifact kind [op] needs. */
    private fun inspects(engine: E2ee, bytes: ByteArray, op: String): Boolean = try {
        val i = engine.inspectBytes(bytes)
        if (op == "complete-pairing") i is InspectedResponse else i is InspectedInvitation
    } catch (e: E2eeException) { false }

    private fun acceptInvitation(engine: E2ee, bytes: ByteArray, approve: IdentityId? = null): Got = try {
        val i = engine.inspectBytes(bytes) as? InspectedInvitation ?: return Got("reject", ErrorCategory.INVALID_ARTIFACT)
        val acc = engine.acceptInvitation(i, PairingApproval.of(approve ?: i.peerIdentityId))
        Got("accept", null, acc.responseBytes())
    } catch (e: E2eeException) { reject(e) }

    private fun completePairing(engine: E2ee, bytes: ByteArray, approve: IdentityId? = null): Got = try {
        val r = engine.inspectBytes(bytes) as? InspectedResponse ?: return Got("reject", ErrorCategory.INVALID_ARTIFACT)
        val done = engine.completePairing(r, PairingApproval.of(approve ?: r.peerIdentityId))
        Got("accept", null, done.relationshipId.toByteArray())
    } catch (e: E2eeException) { reject(e) }

    private fun decodeText(engine: E2ee, text: String): Got = try {
        val bytes = ArtifactText.decode(text)
        try { engine.inspectBytes(bytes); Got("accept", null, bytes) } catch (e: E2eeException) { reject(e) }
    } catch (e: E2eeException) { reject(e) }

    private class Outcome(val outcome: ReceiveOutcome, val category: ErrorCategory?)

    private fun openEnvelope(engine: E2ee, bytes: ByteArray): Outcome {
        val r = engine.open(bytes)
        if (r.status != OpenResult.Status.VERIFIED) {
            if (r.verifiedMessage != null) throw CheckFailure("non-verified result carries a message")
            return Outcome(r.outcome!!, r.category)
        }
        val a = engine.acceptVerified(r.verifiedMessage!!, TestInbox())
        return Outcome(a.outcome, a.category)
    }

    private fun verifyCases(doc: JsonObject, valid: JsonObject, c: Collector) {
        val receivers = FixtureReceivers(valid)
        val seen = HashSet<String>()
        for (ce in doc["cases"].asJsonArray) {
            val k = ce.asJsonObject
            val id = k["id"].asString
            if (!seen.add(id)) { c.fail(id, "duplicate case id"); continue }
            c.check(id) {
                val exp = k["expected"].asJsonObject
                val limit = k["receiver_limits"]?.asJsonObject?.get("max_payload_bytes")?.asInt
                val rcv = receivers.receiver(k["receiver"].asString, k["state"].asString, limit)
                val op = k["operation"].asString
                if (op == "open-envelope") {
                    val want = exp["outcome"]?.asString ?: throw CheckFailure("open-envelope case without expected.outcome")
                    val got = openEnvelope(rcv.engine, unhex(k["input_hex"].asString))
                    ensure(got.outcome.name == want) { "outcome ${got.outcome} (category ${got.category}), expected $want" }
                    c.hint(id, got.category, exp)
                    return@check
                }
                val got = when (op) {
                    "decode-artifact-text" -> decodeText(rcv.engine, k["input_text"].asString)
                    "accept-invitation" -> acceptInvitation(rcv.engine, unhex(k["input_hex"].asString))
                    "complete-pairing" -> completePairing(rcv.engine, unhex(k["input_hex"].asString))
                    else -> throw CheckFailure("unknown operation $op")
                }
                when (val want = exp["result"]?.asString ?: throw CheckFailure("case without expected.result")) {
                    "reject" -> ensure(got.result == want) { "result ${got.result} (category ${got.category}), expected $want" }
                    "accept" -> {
                        ensure(got.result == want) { "result ${got.result} (category ${got.category}), expected $want" }
                        exp["if_accept_bytes_hex"]?.let { eqHex("accepted bytes", it.asString, got.bytes!!) }
                    }
                    "implementation-defined" -> {
                        val allowed = exp["allowed"]?.asJsonArray?.map { it.asString } ?: listOf("accept", "reject")
                        ensure(got.result in allowed) { "result ${got.result} not in $allowed" }
                        if (got.result == "accept") exp["if_accept_bytes_hex"]?.let { eqHex("accepted bytes", it.asString, got.bytes!!) }
                    }
                    else -> throw CheckFailure("unknown expected.result $want")
                }
                if (got.result == "reject") c.hint(id, got.category, exp)
                // Unless rejected_by restricts the rejecting operations, strict inspection must fail too.
                if (exp["result"].asString == "reject" && exp["rejected_by"] == null && op != "decode-artifact-text") {
                    val fresh = receivers.receiver(k["receiver"].asString, k["state"].asString, limit)
                    if (inspects(fresh.engine, unhex(k["input_hex"].asString), op)) {
                        // INTEROP_CLI rev 2: local-state (pairing-stage) checks are enforced by
                        // accept/complete and MAY be skipped by read-only inspect. A case needing
                        // local state without `rejected_by` is a corpus defect (findings K-14), so it
                        // is reported as a note; any other stage is a failure.
                        if (exp["stage"]?.asString == "pairing") c.notes += "${c.file}: $id: stage 'pairing' without rejected_by; read-only inspect accepts (local-state check)"
                        else throw CheckFailure("read-only inspection accepted an input that must fail strict inspection")
                    }
                }
            }
        }
    }

    // ================================================================== sequences.json

    private fun verifySequences(doc: JsonObject, valid: JsonObject, c: Collector) {
        val receivers = FixtureReceivers(valid)
        for (se in doc["sequences"].asJsonArray) {
            val s = se.asJsonObject
            val id = s["id"].asString
            c.check(id) {
                val engines = HashMap<String, E2ee>()
                for ((i, ste) in s["steps"].asJsonArray.withIndex()) {
                    val st = ste.asJsonObject
                    val who = st["receiver"].asString
                    val e = engines.getOrPut(who) { receivers.receiver(who, s["state"].asString).engine }
                    val exp = st["expected"].asJsonObject
                    val input = VectorSupport.resolve(valid, st["input_ref"].asString).asString
                    val approve = st["approve"]?.let { IdentityId.fromHex(VectorSupport.resolve(valid, it.asString).asString) }
                    val tag = "step $i (${st["operation"].asString})"
                    when (st["operation"].asString) {
                        "open-envelope" -> {
                            val got = openEnvelope(e, unhex(input))
                            ensure(got.outcome.name == exp["outcome"].asString) { "$tag: outcome ${got.outcome} (${got.category}), expected ${exp["outcome"].asString}" }
                            c.hint("$id $tag", got.category, exp)
                        }
                        "accept-invitation", "complete-pairing" -> {
                            val got = if (st["operation"].asString == "accept-invitation") acceptInvitation(e, unhex(input), approve)
                            else completePairing(e, unhex(input), approve)
                            val want = if (exp["result"].asString == "ok") "accept" else exp["result"].asString
                            ensure(got.result == want) { "$tag: result ${got.result} (${got.category}), expected $want" }
                            exp["response_ref"]?.let { eqHex("$tag response bytes", VectorSupport.resolve(valid, it.asString).asString, got.bytes!!) }
                            exp["relationship_id_ref"]?.let { eqHex("$tag relationship id", VectorSupport.resolve(valid, it.asString).asString, got.bytes!!) }
                            if (got.result == "reject") c.hint("$id $tag", got.category, exp)
                        }
                        "revoke" -> {
                            val ok = try { e.revokeRelationship(RelationshipId.fromHex(input)); "ok" } catch (x: E2eeException) { "reject" }
                            ensure(ok == exp["result"].asString) { "$tag: $ok, expected ${exp["result"].asString}" }
                        }
                        else -> throw CheckFailure("$tag: unknown operation")
                    }
                }
            }
        }
    }

    // ================================================================== key-validation.json

    private fun verifyKeyValidation(doc: JsonObject, c: Collector) {
        fun expect(e: JsonObject, key: String = "expected"): Boolean = when (val x = e[key].asString) {
            "accept" -> true; "reject" -> false; else -> throw CheckFailure("unknown expectation $x")
        }
        fun run(group: String, arr: JsonArray?, idKey: String, eval: (JsonObject) -> Boolean, key: String = "expected") {
            if (arr == null) { c.fail(group, "missing array"); return }
            for (el in arr) {
                val e = el.asJsonObject
                val id = "$group/" + e[idKey].asString
                c.check(id) {
                    val want = expect(e, key); val got = eval(e)
                    ensure(got == want) { "§5.1 predicate ${if (got) "accepts" else "rejects"}, expected ${e[key].asString}" }
                }
            }
        }
        fun b(e: JsonObject, k: String) = unhex(e[k].asString)
        run("x25519_public", doc["x25519_public"]?.asJsonArray, "id", { WireCodec.isAcceptableX25519(b(it, "public")) })
        run("ed25519_public", doc["ed25519_public"]?.asJsonArray, "id", { WireCodec.isAcceptableEd25519Point(b(it, "public")) })
        run("ed25519_signature", doc["ed25519_signature"]?.asJsonArray, "id", { WireCodec.verifyEd25519(b(it, "public"), b(it, "message"), b(it, "signature")) })
        val xr = doc["cross_reference"]?.asJsonObject
        if (xr != null) {
            run("cross_reference.wycheproof_x25519", xr["wycheproof_x25519"]?.asJsonArray, "tcId",
                { WireCodec.isAcceptableX25519(b(it, "public")) }, "v1_expected")
            run("cross_reference.ed25519_speccheck", xr["ed25519_speccheck"]?.asJsonArray, "case",
                { WireCodec.verifyEd25519(b(it, "public"), b(it, "message"), b(it, "signature")) }, "v1_expected")
            // wycheproof_ed25519 entries carry no message/signature here; they are joined with the
            // Wycheproof file by the e2ee-core JUnit corpus test (KeyValidationCorpusTest).
        }
    }

    /** Pretty JSON of an element (used by the CLI and the generator). */
    internal fun pretty(e: JsonElement): String = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create().toJson(e)
}
