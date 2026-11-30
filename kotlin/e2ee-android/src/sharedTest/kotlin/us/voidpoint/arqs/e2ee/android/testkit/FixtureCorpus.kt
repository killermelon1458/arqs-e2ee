package us.voidpoint.arqs.e2ee.android.testkit

import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.gson.JsonObject
import us.voidpoint.arqs.e2ee.ArtifactText
import us.voidpoint.arqs.e2ee.E2ee
import us.voidpoint.arqs.e2ee.E2eeConfig
import us.voidpoint.arqs.e2ee.InspectedInvitation
import us.voidpoint.arqs.e2ee.InspectedResponse
import us.voidpoint.arqs.e2ee.OpenResult
import us.voidpoint.arqs.e2ee.PairingApproval
import us.voidpoint.arqs.e2ee.ReceiveOutcome
import us.voidpoint.arqs.e2ee.android.AndroidKeystoreKeyProtector
import us.voidpoint.arqs.e2ee.android.AndroidSqliteSecurityStore
import us.voidpoint.arqs.e2ee.codec.WireCodec
import us.voidpoint.arqs.e2ee.store.ClockRecord
import us.voidpoint.arqs.e2ee.store.IdentityRecord
import us.voidpoint.arqs.e2ee.store.InvitationRecord
import us.voidpoint.arqs.e2ee.store.InvitationState
import us.voidpoint.arqs.e2ee.store.RelationshipRecord
import us.voidpoint.arqs.e2ee.store.RelationshipState
import us.voidpoint.arqs.e2ee.store.Role
import us.voidpoint.arqs.e2ee.store.TerminalReason
import java.io.File

/**
 * TEST-ONLY runner for the shared language-neutral corpus in test-vectors/v1 through the PRODUCTION
 * engine path of this adapter: [AndroidSqliteSecurityStore] + [AndroidKeystoreKeyProtector] (real
 * Keystore on device, software key source on the JVM) + core engine + Tink (tink-android).
 *
 * Fixture identities use the PUBLIC TEST-ONLY private keys from valid.json; they are installed by
 * writing an identity record whose key blob is produced by the real protector.
 */
class FixtureCorpus(
    private val read: (String) -> String,
    private val newStore: (String) -> AndroidSqliteSecurityStore,
    private val protectorFor: (String) -> AndroidKeystoreKeyProtector,
) {
    val valid: JsonObject by lazy { parseJson(read("valid.json")) }
    private val ctx: String get() = valid.str("context")
    private val blobs = HashMap<String, ByteArray>()
    private val protectors = HashMap<String, AndroidKeystoreKeyProtector>()
    private var seq = 0
    private val opened = ArrayList<AndroidSqliteSecurityStore>()

    class Report(val name: String) {
        var passed = 0
        val failures = ArrayList<String>()
        val notes = ArrayList<String>()
        fun check(ok: Boolean, what: String) { if (ok) passed++ else failures += what }
        override fun toString(): String = "$name: passed=$passed failed=${failures.size}" +
            (if (failures.isEmpty()) "" else " FAILURES=" + failures.take(20))
    }

    fun close() { opened.forEach { it.close() }; opened.clear() }

    // ------------------------------------------------------------------ identities and states

    /** CBOR text-string header + bytes (lengths < 65536). */
    private fun ctext(s: String): ByteArray {
        val b = s.toByteArray(Charsets.UTF_8)
        val h = when {
            b.size < 24 -> byteArrayOf((0x60 + b.size).toByte())
            b.size < 256 -> byteArrayOf(0x78, b.size.toByte())
            else -> byteArrayOf(0x79, (b.size ushr 8).toByte(), b.size.toByte())
        }
        return h + b
    }

    /** Recomputes the engine's key-blob associated data: C(["arqs-e2ee.local-keys", 1, ctx, identity]). */
    fun localKeysAad(context: String, identityCbor: ByteArray): ByteArray =
        byteArrayOf(0x84.toByte()) + ctext("arqs-e2ee.local-keys") + byteArrayOf(0x01) + ctext(context) + identityCbor

    private fun identity(role: String) = valid.obj("identities").obj(role)

    private fun protector(role: String): AndroidKeystoreKeyProtector = protectors.getOrPut(role) { protectorFor("fx$role") }

    private fun blob(role: String): ByteArray = blobs.getOrPut(role) {
        val id = identity(role)
        val plain = byteArrayOf(1) + id.bin("x25519_private") + id.bin("ed25519_private_seed")
        protector(role).wrap(plain, localKeysAad(ctx, id.bin("identity_cbor")))
    }

    private fun rel(o: JsonObject, self: String, state: RelationshipState, now: Long): RelationshipRecord {
        val ini = o.str("initiator"); val resp = o.str("responder")
        val peer = if (self == ini) resp else ini
        val p = identity(peer)
        return RelationshipRecord(o.bin("relationship_id"), p.bin("identity_id"), p.bin("x25519_public"), p.bin("ed25519_public"),
            ctx, WireCodec.PROFILE, if (self == ini) Role.INITIATOR else Role.RESPONDER, state, now - 1000, if (state == RelationshipState.REVOKED) now - 500 else 0)
    }

    private fun pending(inv: JsonObject, clock: FakeClock): InvitationRecord {
        val life = 24L * 3600 * 1000
        return InvitationRecord(inv.bin("invitation_id"), ctx, inv.bin("signed_bytes"), clock.wall - 1000, clock.wall - 1000 + life, life,
            clock.domain, clock.mono - 1_000_000_000L, InvitationState.PENDING, TerminalReason.NONE, null, null)
    }

    /** Builds a fresh store for [receiver] in the named fixture [state] and loads the engine. */
    fun engine(receiver: String, state: String, config: E2eeConfig = E2eeConfig.defaults(), clock: FakeClock = FakeClock()): E2ee {
        val id = identity(receiver)
        val store = newStore("fx-${receiver}-${seq++}-${System.nanoTime()}.db").also { opened += it }
        val now = clock.wall
        store.inTransaction { t ->
            t.writeIdentity(IdentityRecord(ctx, id.bin("x25519_public"), id.bin("ed25519_public"), blob(receiver), now - 10_000))
            t.writeClock(ClockRecord(now - 10_000, 0, false))
            val r1 = valid.obj("relationship")
            when (state) {
                "B-fresh", "C-fresh" -> Unit
                "A-pending" -> t.writeInvitation(pending(valid.obj("invitation"), clock))
                "paired" -> t.writeRelationship(rel(r1, receiver, RelationshipState.ACTIVE, now))
                "paired-plus-pending" -> {
                    t.writeRelationship(rel(r1, receiver, RelationshipState.ACTIVE, now))
                    if (receiver == "B") t.writeInvitation(pending(valid.obj("pending_invitations").obj("B"), clock))
                }
                "paired-revoked" -> t.writeRelationship(rel(r1, receiver, RelationshipState.REVOKED, now))
                "paired-revoked-plus-pending" -> {
                    t.writeRelationship(rel(r1, receiver, RelationshipState.REVOKED, now))
                    t.writeInvitation(pending(valid.obj("pending_invitations").obj("B"), clock))
                }
                "B-unpaired-pending" -> t.writeInvitation(pending(valid.obj("pending_invitations").obj("B"), clock))
                "C-unpaired-pending" -> t.writeInvitation(pending(valid.obj("pending_invitations").obj("C"), clock))
                "B-two-relationships" -> {
                    t.writeRelationship(rel(r1, receiver, RelationshipState.ACTIVE, now))
                    t.writeRelationship(rel(valid.obj("relationship_2"), receiver, RelationshipState.ACTIVE, now))
                }
                else -> throw IllegalArgumentException("unknown fixture state $state")
            }
        }
        return E2ee.load(store, protector(receiver), config, clock)
    }

    private fun configFor(c: JsonObject): E2eeConfig {
        val lim = c["receiver_limits"]?.asJsonObject ?: return E2eeConfig.defaults()
        val b = E2eeConfig.builder()
        lim["max_payload_bytes"]?.let { b.maxPayloadBytes(it.asInt) }
        return b.build()
    }

    // ------------------------------------------------------------------ valid.json

    fun runValid(): Report {
        val r = Report("valid.json")
        for ((role, e) in valid.obj("identities").entrySet()) {
            val o = e.o()
            r.check(WireCodec.encodeIdentity(o.bin("x25519_public"), o.bin("ed25519_public")).contentEquals(o.bin("identity_cbor")), "identity_cbor $role")
            r.check(WireCodec.identityId(o.bin("x25519_public"), o.bin("ed25519_public")).contentEquals(o.bin("identity_id")), "identity_id $role")
        }
        // the installed engines must derive the same public identity from the test-only private keys
        for (role in listOf("A", "B", "C")) {
            val e = engine(role, if (role == "C") "C-fresh" else "paired")
            r.check(e.identityId.toByteArray().contentEquals(identity(role).bin("identity_id")), "engine identity $role")
        }
        val inv = valid.obj("invitation"); val resp = valid.obj("response")
        r.check(WireCodec.sha256(inv.bin("signed_bytes")).contentEquals(inv.bin("invitation_hash")), "invitation hash")
        r.check(ArtifactText.decode(inv.str("text")).contentEquals(inv.bin("signed_bytes")), "invitation text decode")
        r.check(ArtifactText.encode(inv.bin("signed_bytes")) == inv.str("text"), "invitation text encode")
        r.check(ArtifactText.decode(resp.str("text")).contentEquals(resp.bin("signed_bytes")), "response text decode")
        r.check(WireCodec.sigStructure(inv.bin("payload_cbor")).contentEquals(inv.bin("sig_structure")), "invitation Sig_structure")
        r.check(WireCodec.coseSign1(inv.bin("payload_cbor"), inv.bin("signature")).contentEquals(inv.bin("signed_bytes")), "invitation COSE_Sign1")
        r.check(WireCodec.verifyEd25519(identity("A").bin("ed25519_public"), inv.bin("sig_structure"), inv.bin("signature")), "invitation signature")
        r.check(WireCodec.verifyEd25519(identity("B").bin("ed25519_public"), resp.bin("sig_structure"), resp.bin("signature")), "response signature")
        val rel = valid.obj("relationship")
        r.check(WireCodec.relationshipId(WireCodec.sha256(inv.bin("signed_bytes")), WireCodec.sha256(resp.bin("signed_bytes")))
            .contentEquals(rel.bin("relationship_id")), "relationship id")
        // artifacts through the real engine: B inspects A's invitation, A inspects B's response
        val b = engine("B", "B-fresh")
        val seenInv = b.inspect(inv.str("text"))
        r.check(seenInv is InspectedInvitation && seenInv.peerIdentityId.toByteArray().contentEquals(identity("A").bin("identity_id")), "inspect invitation")
        val a = engine("A", "A-pending")
        val seenResp = a.inspect(resp.str("text"))
        r.check(seenResp is InspectedResponse, "inspect response")
        if (seenResp is InspectedResponse) {
            val done = a.completePairing(seenResp, PairingApproval.of(seenResp.peerIdentityId))
            r.check(done.relationshipId.toByteArray().contentEquals(rel.bin("relationship_id")), "completePairing relationship id")
        }
        // messages: decrypt independently generated (deterministic-ephemeral) envelopes with Tink
        val msgs = valid["messages"].asJsonArray.map { it.o() } +
            valid.obj("extra_messages").entrySet().map { it.value.o() }
        for (m in msgs) {
            val label = m.str("label")
            val to = m.str("recipient")
            val state = if (label.startsWith("m4")) "B-two-relationships" else "paired"
            val e = engine(to, state)
            r.check(WireCodec.hpkeInfo(identity(to).bin("identity_id")).contentEquals(m.bin("hpke_info")), "hpke info $label")
            r.check(WireCodec.envelope(identity(to).bin("identity_id"), m.bin("enc_and_ct")).contentEquals(m.bin("envelope")), "envelope encoding $label")
            val res = e.open(m.bin("envelope"))
            r.check(res.status == OpenResult.Status.VERIFIED, "open $label -> ${res.status}/${res.category}")
            val v = res.verifiedMessage ?: continue
            r.check(v.payload().contentEquals(m.bin("application_payload")), "payload $label")
            r.check(v.messageId.toByteArray().contentEquals(m.bin("message_id")), "message id $label")
            r.check(v.contentDigest.toByteArray().contentEquals(m.bin("replay_digest")), "replay digest $label")
            r.check(v.relationshipId.toByteArray().contentEquals(m.bin("relationship_id")), "relationship $label")
            r.check(e.acceptVerified(v, TestInboxTable.handler()).outcome == ReceiveOutcome.ACCEPTED, "accept $label")
            val again = e.open(m.bin("envelope")).verifiedMessage
            r.check(again != null && e.acceptVerified(again, TestInboxTable.handler()).outcome == ReceiveOutcome.DUPLICATE, "duplicate $label")
        }
        // same message ID: re-encryption is a DUPLICATE, different content a MESSAGE_ID_CONFLICT
        val ex = valid.obj("extra_messages")
        val e = engine("B", "paired")
        val first = e.open(valid["messages"].asJsonArray[0].o().bin("envelope")).verifiedMessage!!
        r.check(e.acceptVerified(first, TestInboxTable.handler()).outcome == ReceiveOutcome.ACCEPTED, "m1 accepted")
        val re = e.open(ex.obj("m1_reencrypted").bin("envelope")).verifiedMessage
        r.check(re != null && e.acceptVerified(re, TestInboxTable.handler()).outcome == ReceiveOutcome.DUPLICATE, "m1_reencrypted duplicate")
        val cf = e.open(ex.obj("m1_conflict").bin("envelope")).verifiedMessage
        val cfr = cf?.let { e.acceptVerified(it, TestInboxTable.handler()) }
        r.check(cfr != null && cfr.outcome == ReceiveOutcome.PERMANENT_REJECT && cfr.category == us.voidpoint.arqs.e2ee.ErrorCategory.MESSAGE_ID_CONFLICT, "m1_conflict conflict")
        return r
    }

    // ------------------------------------------------------------------ negative / case files

    fun runNegativeEnvelopes(): Report {
        val r = Report("negative-envelopes.json")
        for (ce in parseJson(read("negative-envelopes.json"))["cases"].asJsonArray) {
            val c = ce.o()
            val id = c.str("id")
            val expected = ReceiveOutcome.valueOf(c.obj("expected").str("outcome"))
            val e = engine(c.str("receiver"), c.str("state"), configFor(c))
            val res = e.open(c.bin("input_hex"))
            val actual = res.outcome ?: res.verifiedMessage?.let { e.acceptVerified(it, TestInboxTable.handler()).outcome }
            r.check(actual == expected, "$id expected $expected got $actual/${res.category}")
        }
        return r
    }

    fun runNegativeArtifacts(): Report {
        val r = Report("negative-artifacts.json")
        for (ce in parseJson(read("negative-artifacts.json"))["cases"].asJsonArray) {
            val c = ce.o()
            val id = c.str("id")
            val exp = c.obj("expected")
            val expectAccept = exp.str("result") == "accept"
            val rejectedBy = exp["rejected_by"]?.asJsonArray?.map { it.asString }
            val op = c.str("operation")
            val e = engine(c.str("receiver"), c.str("state"))
            val bytes = c.bin("input_hex")
            val inspected = runCatching { e.inspectBytes(bytes) }
            val completed = inspected.mapCatching { seen ->
                when (op) {
                    "accept-invitation" -> e.acceptInvitation(seen as InspectedInvitation, PairingApproval.of(seen.peerIdentityId))
                    "complete-pairing" -> e.completePairing(seen as InspectedResponse, PairingApproval.of(seen.peerIdentityId))
                    else -> throw IllegalArgumentException(op)
                }
            }
            val inspectedAsKind = inspected.getOrNull()?.let { if (op == "accept-invitation") it is InspectedInvitation else it is InspectedResponse } ?: false
            if (expectAccept) {
                r.check(completed.isSuccess, "$id expected accept, got ${completed.exceptionOrNull()}")
            } else {
                r.check(completed.isFailure, "$id expected reject but $op succeeded")
                // INTEROP_CLI rev 2: inspect MAY leave self-pairing, key-reuse and local-state (stage
                // "pairing") checks to accept/complete. Every other defect must fail strict inspection.
                val stage = exp["stage"]?.asString
                if (rejectedBy == null && stage != "pairing") r.check(!inspectedAsKind, "$id expected strict inspect to reject (stage $stage)")
                if (rejectedBy == null && stage == "pairing" && inspectedAsKind) r.notes += "$id: inspect accepted, $op rejected (stage pairing)"
            }
        }
        return r
    }

    fun runNegativeText(): Report {
        val r = Report("negative-text.json")
        val b = engine("B", "B-fresh")
        for (ce in parseJson(read("negative-text.json"))["cases"].asJsonArray) {
            val c = ce.o()
            val id = c.str("id")
            val exp = c.obj("expected")
            // decode-artifact-text = bounded text decoding + strict artifact parsing (receiver B, B-fresh)
            val got = runCatching { ArtifactText.decode(c.str("input_text")).also { b.inspectBytes(it) } }
            when (exp.str("result")) {
                "reject" -> r.check(got.isFailure, "$id expected reject")
                "accept" -> r.check(got.isSuccess, "$id expected accept")
                else -> {
                    val ok = got.isFailure || exp["if_accept_bytes_hex"] == null || got.getOrThrow().contentEquals(exp.bin("if_accept_bytes_hex"))
                    r.check(ok, "$id accepted with different bytes")
                    r.notes += "$id implementation-defined -> " + (if (got.isSuccess) "accept" else "reject")
                }
            }
        }
        return r
    }

    // ------------------------------------------------------------------ key-validation.json

    /**
     * The full §5.1 corpus: the production predicates (WireCodec delegates to the engine's
     * KeyPolicy/Crypto), every X25519 value as HPKE `enc` through the engine's open path, every
     * X25519 value as an identity key in a signed invitation through strict inspect, and every
     * Ed25519 signature through the production verifier; plus the Wycheproof/speccheck cross-reference.
     */
    fun runKeyValidation(wycheproofEd25519: () -> String): Report {
        val r = Report("key-validation.json")
        val kv = parseJson(read("key-validation.json"))
        val b = engine("B", "paired")
        val bId = identity("B").bin("identity_id")
        val m = identity("M")
        val signer = Ed25519Sign(m.bin("ed25519_private_seed")) // test-only signer for crafted invitations
        for (ee in kv["x25519_public"].asJsonArray) {
            val e = ee.o(); val id = e.str("id"); val pub = e.bin("public")
            val accept = e.str("expected") == "accept"
            r.check(WireCodec.isAcceptableX25519(pub) == accept, "x25519 predicate $id")
            // as HPKE enc (32 bytes only; the envelope must not verify either way: junk ciphertext)
            if (pub.size == 32) {
                val res = b.open(WireCodec.envelope(bId, pub + ByteArray(64) { 7 }))
                r.check(res.status == OpenResult.Status.PERMANENT_REJECT, "x25519 as enc $id -> ${res.status}")
            }
            // as the identity X25519 key of a correctly self-signed invitation
            if (pub.size == 32) {
                val payload = WireCodec.invitationPayload(ByteArray(32) { 3 }, ctx, pub, m.bin("ed25519_public"))
                val art = WireCodec.coseSign1(payload, signer.sign(WireCodec.sigStructure(payload)))
                val ok = runCatching { b.inspectBytes(art) }.isSuccess
                r.check(ok == accept, "x25519 as identity key $id inspect=$ok")
            }
        }
        val sv = kv["ed25519_signature"].asJsonArray.map { it.o() }.first { it.str("id") == "ed25519-sig-valid" }
        val validSig = sv.bin("message") to sv.bin("signature")
        for (ee in kv["ed25519_public"].asJsonArray) {
            val e = ee.o(); val id = e.str("id")
            val accept = e.str("expected") == "accept"
            val predicate = WireCodec.isAcceptableEd25519Point(e.bin("public"))
            val reasons = e["reasons"].asJsonArray.map { it.asString }.toSet()
            if (!accept && predicate && reasons == setOf("A_not_on_curve")) {
                // The byte predicate covers canonical encoding and small order only; point decoding
                // (existence of x) is enforced by Tink inside verification. Check that path instead.
                r.check(!WireCodec.verifyEd25519(e.bin("public"), validSig.first, validSig.second), "ed25519 undecodable A must never verify $id")
                r.notes += "$id: byte predicate accepts; rejected by verification (point decoding in Tink)"
            } else {
                r.check(predicate == accept, "ed25519 point predicate $id")
            }
        }
        for (ee in kv["ed25519_signature"].asJsonArray) {
            val e = ee.o(); val id = e.str("id")
            val got = WireCodec.verifyEd25519(e.bin("public"), e.bin("message"), e.bin("signature"))
            r.check(got == (e.str("expected") == "accept"), "ed25519 signature $id got=$got")
        }
        val xr = kv.obj("cross_reference")
        for (ee in xr["wycheproof_x25519"].asJsonArray) {
            val e = ee.o()
            r.check(WireCodec.isAcceptableX25519(e.bin("public")) == (e.str("v1_expected") == "accept"), "wycheproof x25519 tc${e["tcId"]}")
        }
        for (ee in xr["ed25519_speccheck"].asJsonArray) {
            val e = ee.o()
            val got = WireCodec.verifyEd25519(e.bin("public"), e.bin("message"), e.bin("signature"))
            r.check(got == (e.str("v1_expected") == "accept"), "speccheck ${e["case"]} got=$got")
        }
        val expectedByTc = xr["wycheproof_ed25519"].asJsonArray.associate { it.o()["tcId"].asInt to (it.o().str("v1_expected") == "accept") }
        var wy = 0
        for (g in parseJson(wycheproofEd25519())["testGroups"].asJsonArray) {
            val pk = g.o().obj("publicKey").bin("pk")
            for (te in g.o()["tests"].asJsonArray) {
                val t = te.o(); val tc = t["tcId"].asInt
                val exp = expectedByTc[tc] ?: continue
                val got = WireCodec.verifyEd25519(pk, t.bin("msg"), t.bin("sig"))
                r.check(got == exp, "wycheproof ed25519 tc$tc got=$got")
                wy++
            }
        }
        r.notes += "wycheproof ed25519 evaluated: $wy of ${expectedByTc.size}"
        return r
    }

    companion object {
        /** Reads fixtures from the repository checkout (JVM tests run in kotlin/e2ee-android). */
        fun repoReader(): (String) -> String {
            val v1 = File("../../test-vectors/v1")
            return { name -> File(v1, name).readText() }
        }
    }
}
