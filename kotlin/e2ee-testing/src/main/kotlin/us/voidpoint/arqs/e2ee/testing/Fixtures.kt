package us.voidpoint.arqs.e2ee.testing

import com.google.crypto.tink.HybridDecrypt
import com.google.crypto.tink.InsecureSecretKeyAccess
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.hybrid.HpkeParameters
import com.google.crypto.tink.hybrid.HpkePrivateKey
import com.google.crypto.tink.hybrid.HpkePublicKey
import com.google.crypto.tink.hybrid.HybridConfig
import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.X25519
import com.google.crypto.tink.util.Bytes
import com.google.crypto.tink.util.SecretBytes
import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import org.bouncycastle.crypto.hpke.HPKE
import us.voidpoint.arqs.e2ee.ArtifactText
import us.voidpoint.arqs.e2ee.E2eeException
import us.voidpoint.arqs.e2ee.codec.WireCodec
import java.math.BigInteger
import java.security.MessageDigest

/**
 * TEST-ONLY generator and verifier for the Kotlin workstream's machine-readable fixture format
 * `arqs-e2ee-fixtures/kotlin-1` (documented in kotlin/e2ee-cli/README.md). All private keys in a
 * fixture are PUBLIC TEST VALUES derived from fixed labels. HPKE uses BouncyCastle's
 * deterministic `setupBaseS(pkR, info, kpE)` with a fixed `ikmE`; the production library never
 * exposes deterministic encryption. Verification uses only the public core codec plus Tink.
 */
public object Fixtures {
    public const val FORMAT: String = "arqs-e2ee-fixtures/kotlin-1"
    public const val CONTEXT: String = "us.voidpoint.e2ee.fixture"

    private fun sha256(s: String) = MessageDigest.getInstance("SHA-256").digest(s.toByteArray())
    private fun h(b: ByteArray) = hex(b)
    private fun unhex(s: String): ByteArray {
        require(s.length % 2 == 0 && s.all { it in '0'..'9' || it in 'a'..'f' }) { "fixture hex must be lowercase" }
        return ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    }

    public class TestIdentity(label: String) {
        public val x25519Private: ByteArray = sha256("arqs-e2ee fixture $label x25519")
        public val ed25519Seed: ByteArray = sha256("arqs-e2ee fixture $label ed25519")
        public val x25519Public: ByteArray = X25519.publicFromPrivate(x25519Private)
        public val ed25519Public: ByteArray = Ed25519Sign.KeyPair.newKeyPairFromSeed(ed25519Seed).publicKey
        public val identityId: ByteArray = WireCodec.identityId(x25519Public, ed25519Public)
        public fun sign(m: ByteArray): ByteArray = Ed25519Sign(ed25519Seed).sign(m)
        public fun sign1(payload: ByteArray): ByteArray = WireCodec.coseSign1(payload, sign(WireCodec.sigStructure(payload)))
        internal fun json(): JsonObject = JsonObject().apply {
            addProperty("x25519_private", h(x25519Private)); addProperty("ed25519_seed", h(ed25519Seed))
            addProperty("x25519_public", h(x25519Public)); addProperty("ed25519_public", h(ed25519Public))
            addProperty("identity", h(WireCodec.encodeIdentity(x25519Public, ed25519Public)))
            addProperty("identity_id", h(identityId))
        }
    }

    private fun bcHpke() = HPKE(HPKE.mode_base, HPKE.kem_X25519_SHA256, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)

    /** Deterministic RFC 9180 Base-mode seal (test only). Returns (enc, ct). */
    public fun deterministicSeal(recipientX25519: ByteArray, info: ByteArray, plaintext: ByteArray, ikmE: ByteArray): Pair<ByteArray, ByteArray> {
        val bc = bcHpke()
        val ctx = bc.setupBaseS(bc.deserializePublicKey(recipientX25519), info, bc.deriveKeyPair(ikmE))
        return ctx.encapsulation to ctx.seal(ByteArray(0), plaintext)
    }

    private val L = BigInteger.ONE.shiftLeft(252) + BigInteger("27742317777372353535851937790883648493")
    private fun le32(x: BigInteger) = x.toByteArray().reversedArray().copyOf(32)

    /** Generates the complete fixture set as pretty-printed JSON (byte-for-byte reproducible). */
    @JvmStatic
    public fun generate(): String {
        val ini = TestIdentity("initiator"); val res = TestIdentity("responder")
        val root = JsonObject()
        root.addProperty("format", FORMAT)
        root.addProperty("note", "All private keys and ikmE values are PUBLIC TEST-ONLY values. Hex is lowercase.")
        root.addProperty("generator", "kotlin e2ee-testing Fixtures.generate(); Tink 1.24.0 Ed25519/X25519, BouncyCastle 1.87 deterministic HPKE")
        root.addProperty("context", CONTEXT)
        root.add("initiator", ini.json()); root.add("responder", res.json())

        val invId = sha256("arqs-e2ee fixture invitation id")
        val invPayload = WireCodec.invitationPayload(invId, CONTEXT, ini.x25519Public, ini.ed25519Public)
        val invSig = ini.sign(WireCodec.sigStructure(invPayload))
        val inv = WireCodec.coseSign1(invPayload, invSig)
        val invHash = WireCodec.sha256(inv)
        root.add("invitation", JsonObject().apply {
            addProperty("invitation_id", h(invId)); addProperty("payload", h(invPayload))
            addProperty("sig_structure", h(WireCodec.sigStructure(invPayload))); addProperty("signature", h(invSig))
            addProperty("artifact", h(inv)); addProperty("text", ArtifactText.encode(inv)); addProperty("hash", h(invHash))
        })
        val respPayload = WireCodec.responsePayload(invId, invHash, CONTEXT, res.x25519Public, res.ed25519Public)
        val respSig = res.sign(WireCodec.sigStructure(respPayload))
        val resp = WireCodec.coseSign1(respPayload, respSig)
        val respHash = WireCodec.sha256(resp)
        root.add("response", JsonObject().apply {
            addProperty("payload", h(respPayload)); addProperty("sig_structure", h(WireCodec.sigStructure(respPayload)))
            addProperty("signature", h(respSig)); addProperty("artifact", h(resp)); addProperty("text", ArtifactText.encode(resp))
            addProperty("hash", h(respHash))
        })
        val relId = WireCodec.relationshipId(invHash, respHash)
        root.addProperty("relationship_id", h(relId))

        val messages = JsonArray()
        val specs = listOf(
            Triple("initiator->responder", "", "m1"),
            Triple("responder->initiator", "68656c6c6f2c20776f726c64", "m2"),
            Triple("initiator->responder", h(ByteArray(300) { it.toByte() }), "m3"),
        )
        for ((dir, payloadHex, label) in specs) {
            val (s, r) = if (dir.startsWith("initiator")) ini to res else res to ini
            val mid = sha256("arqs-e2ee fixture message id $label").copyOf(16)
            val payload = unhex(payloadHex)
            val inner = WireCodec.messagePayload(CONTEXT, relId, s.identityId, r.identityId, mid, payload)
            val sig = s.sign(WireCodec.sigStructure(inner))
            val signed = WireCodec.coseSign1(inner, sig)
            val info = WireCodec.hpkeInfo(r.identityId)
            val ikmE = sha256("arqs-e2ee fixture ikmE $label")
            val (enc, ct) = deterministicSeal(r.x25519Public, info, signed, ikmE)
            val env = WireCodec.envelope(r.identityId, enc + ct)
            messages.add(JsonObject().apply {
                addProperty("name", label); addProperty("direction", dir); addProperty("message_id", h(mid))
                addProperty("application_payload", payloadHex); addProperty("inner_payload", h(inner))
                addProperty("sig_structure", h(WireCodec.sigStructure(inner))); addProperty("signature", h(sig))
                addProperty("signed_message", h(signed)); addProperty("outer_header", h(WireCodec.outerHeader(r.identityId)))
                addProperty("hpke_info", h(info)); addProperty("hpke_aad", ""); addProperty("hpke_ikmE", h(ikmE))
                addProperty("enc", h(enc)); addProperty("ciphertext", h(ct)); addProperty("envelope", h(env))
                addProperty("content_digest", h(WireCodec.sha256(inner)))
                add("replay_key", JsonObject().apply {
                    addProperty("local_identity_id", h(r.identityId)); addProperty("relationship_id", h(relId))
                    addProperty("sender_identity_id", h(s.identityId)); addProperty("message_id", h(mid))
                })
            })
        }
        root.add("messages", messages)
        root.add("negative", negatives(ini, res, invId, invPayload, inv, relId))
        return GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create().toJson(root) + "\n"
    }

    private fun negatives(ini: TestIdentity, res: TestIdentity, invId: ByteArray, invPayload: ByteArray, inv: ByteArray, relId: ByteArray): JsonArray {
        val out = JsonArray()
        fun add(name: String, kind: String, bytes: ByteArray) = out.add(JsonObject().apply {
            addProperty("name", name); addProperty("kind", kind); addProperty("hex", h(bytes)); addProperty("expect", "reject")
        })
        val sig = WireCodec.decodeSign1(inv, 4096).signature()
        val plBstr = cborBstr(invPayload); val sgBstr = cborBstr(sig)
        add("artifact: COSE alg -8", "artifact", unhex("d284" + "43a10127" + "a0") + plBstr + sgBstr)
        add("artifact: untagged COSE_Sign1", "artifact", unhex("84" + "43a10132" + "a0") + plBstr + sgBstr)
        add("artifact: wrong tag 98", "artifact", unhex("d86284" + "43a10132" + "a0") + plBstr + sgBstr)
        add("artifact: extra protected header", "artifact", unhex("d284" + "46a20132044100" + "a0") + plBstr + sgBstr)
        add("artifact: non-empty unprotected header", "artifact", unhex("d284" + "43a10132" + "a10441aa") + plBstr + sgBstr)
        add("artifact: detached payload", "artifact", unhex("d284" + "43a10132" + "a0" + "f6") + sgBstr)
        add("artifact: trailing byte", "artifact", inv + byteArrayOf(0))
        val s = BigInteger(1, sig.copyOfRange(32, 64).reversedArray())
        add("artifact: S+L malleated signature", "artifact", WireCodec.coseSign1(invPayload, sig.copyOfRange(0, 32) + le32(s + L)))
        add("artifact: signature bit flip", "artifact", WireCodec.coseSign1(invPayload, sig.copyOf().also { it[5] = (it[5].toInt() xor 1).toByte() }))
        // Small-order (identity point) A with R = identity, S = 0: satisfies BOTH equations, policy rejects.
        val ident = unhex("01" + "00".repeat(31))
        val pSo = WireCodec.invitationPayload(invId, CONTEXT, ini.x25519Public, ident)
        add("artifact: small-order Ed25519 A and R (equation holds)", "artifact", WireCodec.coseSign1(pSo, ident + ByteArray(32)))
        val nonCanonA = unhex("ee" + "ff".repeat(30) + "7f") // y = p + 1
        add("artifact: non-canonical Ed25519 A", "artifact",
            WireCodec.coseSign1(WireCodec.invitationPayload(invId, CONTEXT, ini.x25519Public, nonCanonA), sig))
        val p = BigInteger.ONE.shiftLeft(255) - BigInteger.valueOf(19)
        val xBad = linkedMapOf(
            "u=0" to le32(BigInteger.ZERO), "u=1" to le32(BigInteger.ONE), "u=p-1" to le32(p - BigInteger.ONE),
            "order-8 a" to unhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            "order-8 b" to unhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
            "u=p" to le32(p), "u=p+1" to le32(p + BigInteger.ONE), "u=2^255-1" to le32(BigInteger.ONE.shiftLeft(255) - BigInteger.ONE),
            "valid u with bit 255 set" to ini.x25519Public.copyOf().also { it[31] = (it[31].toInt() or 0x80).toByte() },
        )
        for ((n, x) in xBad) {
            // correctly self-signed with the real Ed25519 key: only the X25519 check can reject it
            add("artifact: identity X25519 $n", "artifact", ini.sign1(WireCodec.invitationPayload(invId, CONTEXT, x, ini.ed25519Public)))
        }
        add("artifact: invitation version 2", "artifact", ini.sign1(cborReplaceOnce(invPayload, "746174696f6e01", "746174696f6e02")))
        add("artifact: unknown profile", "artifact", ini.sign1(cborReplaceOnce(invPayload,
            "6f" + h("hpke-ed25519.v1".toByteArray()), "6f" + h("hpke-ed25519.v9".toByteArray()))))

        // Envelopes addressed to the responder.
        val mid = ByteArray(16) { 0x11 }
        val inner = WireCodec.messagePayload(CONTEXT, relId, ini.identityId, res.identityId, mid, "neg".toByteArray())
        val signed = ini.sign1(inner)
        val info = WireCodec.hpkeInfo(res.identityId)
        val (enc, ct) = deterministicSeal(res.x25519Public, info, signed, sha256("arqs-e2ee fixture negative ikmE"))
        val good = WireCodec.envelope(res.identityId, enc + ct)
        add("envelope: tag bit flip", "envelope", good.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() })
        add("envelope: wrong recipient id in header", "envelope", WireCodec.envelope(ini.identityId, enc + ct))
        add("envelope: header version 2", "envelope", cborReplaceOnce(good, "8301", "8302"))
        add("envelope: truncated enc||ct (47 bytes)", "envelope", WireCodec.envelope(res.identityId, (enc + ct).copyOf(47)))
        add("envelope: trailing byte", "envelope", good + byteArrayOf(0))
        for ((n, e) in xBad) add("envelope: enc $n", "envelope", WireCodec.envelope(res.identityId, e + ct))
        val (enc2, ct2) = deterministicSeal(res.x25519Public, WireCodec.hpkeInfo(ini.identityId), signed, sha256("arqs-e2ee fixture negative ikmE"))
        add("envelope: HPKE info for a different recipient", "envelope", WireCodec.envelope(res.identityId, enc2 + ct2))
        val bcAad = bcHpke().let { bc ->
            val c = bc.setupBaseS(bc.deserializePublicKey(res.x25519Public), info, bc.deriveKeyPair(sha256("aad")))
            c.encapsulation + c.seal(byteArrayOf(1), signed)
        }
        add("envelope: non-empty HPKE AAD", "envelope", WireCodec.envelope(res.identityId, bcAad))
        val badSig = WireCodec.coseSign1(inner, res.sign(WireCodec.sigStructure(inner))) // signed by the wrong key
        add("envelope: inner signed by non-pinned key", "envelope", sealTo(res, badSig))
        val s2 = BigInteger(1, signed.copyOfRange(signed.size - 32, signed.size).reversedArray())
        add("envelope: inner S+L", "envelope", sealTo(res, signed.copyOf(signed.size - 32) + le32(s2 + L)))
        val wrongCtx = ini.sign1(WireCodec.messagePayload("other.context", relId, ini.identityId, res.identityId, mid, ByteArray(0)))
        add("envelope: inner wrong context", "envelope", sealTo(res, wrongCtx))
        val wrongRcpt = ini.sign1(WireCodec.messagePayload(CONTEXT, relId, ini.identityId, ini.identityId, mid, ByteArray(0)))
        add("envelope: inner wrong recipient", "envelope", sealTo(res, wrongRcpt))
        val wrongRel = ini.sign1(WireCodec.messagePayload(CONTEXT, ByteArray(32), ini.identityId, res.identityId, mid, ByteArray(0)))
        add("envelope: inner unknown relationship", "envelope", sealTo(res, wrongRel))
        return out
    }

    private fun sealTo(r: TestIdentity, signed: ByteArray): ByteArray {
        val (e, c) = deterministicSeal(r.x25519Public, WireCodec.hpkeInfo(r.identityId), signed, sha256("seal " + h(signed)))
        return WireCodec.envelope(r.identityId, e + c)
    }

    private fun cborBstr(b: ByteArray): ByteArray = when {
        b.size < 24 -> byteArrayOf((0x40 or b.size).toByte()) + b
        b.size < 256 -> byteArrayOf(0x58, b.size.toByte()) + b
        else -> byteArrayOf(0x59, (b.size shr 8).toByte(), b.size.toByte()) + b
    }

    private fun cborReplaceOnce(b: ByteArray, from: String, to: String): ByteArray {
        val s = h(b); val i = s.indexOf(from); require(i >= 0 && i % 2 == 0) { "pattern not found" }
        return unhex(s.substring(0, i) + to + s.substring(i + from.length))
    }

    // ================================================================== verification

    public class Report internal constructor(public val passed: Int, public val failures: List<String>) {
        public val ok: Boolean get() = failures.isEmpty() && passed > 0
    }

    private fun openRaw(r: JsonObject, envelope: ByteArray, senderEd: ByteArray, expect: JsonObject?): ByteArray {
        val rx = unhex(r["x25519_public"].asString); val rid = unhex(r["identity_id"].asString)
        val env = WireCodec.decodeEnvelope(envelope, 1 shl 21)
        check(env.recipientIdentityId().contentEquals(rid)) { "wrong recipient" }
        val ec = env.encAndCt()
        check(WireCodec.isAcceptableX25519(ec.copyOf(32))) { "enc fails §5.1" }
        HybridConfig.register()
        val params = HpkeParameters.builder().setVariant(HpkeParameters.Variant.NO_PREFIX)
            .setKemId(HpkeParameters.KemId.DHKEM_X25519_HKDF_SHA256).setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_256_GCM).build()
        val priv = HpkePrivateKey.create(HpkePublicKey.create(params, Bytes.copyFrom(rx), null),
            SecretBytes.copyFrom(unhex(r["x25519_private"].asString), InsecureSecretKeyAccess.get()))
        val dec = KeysetHandle.newBuilder().addEntry(KeysetHandle.importKey(priv).withRandomId().makePrimary()).build()
            .getPrimitive(RegistryConfiguration.get(), HybridDecrypt::class.java)
        val signed = dec.decrypt(ec, WireCodec.hpkeInfo(rid))
        val s1 = WireCodec.decodeSign1(signed, 1 shl 21)
        val m = WireCodec.decodeMessage(s1.payload(), 1 shl 20)
        check(WireCodec.verifyEd25519(senderEd, WireCodec.sigStructure(s1.payload()), s1.signature())) { "inner signature" }
        check(m.context == CONTEXT) { "context" }
        check(m.recipientIdentityId().contentEquals(rid)) { "inner recipient" }
        if (expect != null) {
            check(m.relationshipId().contentEquals(unhex(expect["relationship_id"].asString))) { "relationship" }
        }
        return signed
    }

    /** Verifies every fixture file (JSON text) and returns pass/fail details. */
    @JvmStatic
    public fun verify(jsonText: String): Report {
        val fails = ArrayList<String>(); var pass = 0
        fun check(name: String, block: () -> Boolean) {
            val ok = try { block() } catch (e: Exception) { fails += "$name: ${e.javaClass.simpleName}: ${e.message}"; return }
            if (ok) pass++ else fails += name
        }
        val root = JsonParser.parseString(jsonText).asJsonObject
        if (root["format"]?.asString != FORMAT) return Report(0, listOf("unsupported fixture format"))
        val ini = root["initiator"].asJsonObject; val res = root["responder"].asJsonObject
        fun b(o: JsonObject, k: String) = unhex(o[k].asString)
        for ((n, o) in listOf("initiator" to ini, "responder" to res)) {
            check("$n x25519 public from private") { X25519.publicFromPrivate(b(o, "x25519_private")).contentEquals(b(o, "x25519_public")) }
            check("$n ed25519 public from seed") { Ed25519Sign.KeyPair.newKeyPairFromSeed(b(o, "ed25519_seed")).publicKey.contentEquals(b(o, "ed25519_public")) }
            check("$n identity encoding") { WireCodec.encodeIdentity(b(o, "x25519_public"), b(o, "ed25519_public")).contentEquals(b(o, "identity")) }
            check("$n identity id") { WireCodec.identityId(b(o, "x25519_public"), b(o, "ed25519_public")).contentEquals(b(o, "identity_id")) }
        }
        val ctx = root["context"].asString
        val inv = root["invitation"].asJsonObject; val resp = root["response"].asJsonObject
        check("invitation payload") { WireCodec.invitationPayload(b(inv, "invitation_id"), ctx, b(ini, "x25519_public"), b(ini, "ed25519_public")).contentEquals(b(inv, "payload")) }
        check("invitation sig_structure") { WireCodec.sigStructure(b(inv, "payload")).contentEquals(b(inv, "sig_structure")) }
        check("invitation signature (deterministic Ed25519)") { Ed25519Sign(b(ini, "ed25519_seed")).sign(b(inv, "sig_structure")).contentEquals(b(inv, "signature")) }
        check("invitation artifact") { WireCodec.coseSign1(b(inv, "payload"), b(inv, "signature")).contentEquals(b(inv, "artifact")) }
        check("invitation text") { ArtifactText.encode(b(inv, "artifact")) == inv["text"].asString && ArtifactText.decode(inv["text"].asString).contentEquals(b(inv, "artifact")) }
        check("invitation hash") { WireCodec.sha256(b(inv, "artifact")).contentEquals(b(inv, "hash")) }
        check("invitation strict decode + signature") { WireCodec.decodeArtifact(b(inv, "artifact")).let { it.kind == "invitation" && it.signatureValid && it.context == ctx } }
        check("response payload") { WireCodec.responsePayload(b(inv, "invitation_id"), b(inv, "hash"), ctx, b(res, "x25519_public"), b(res, "ed25519_public")).contentEquals(b(resp, "payload")) }
        check("response signature") { Ed25519Sign(b(res, "ed25519_seed")).sign(b(resp, "sig_structure")).contentEquals(b(resp, "signature")) }
        check("response artifact") { WireCodec.coseSign1(b(resp, "payload"), b(resp, "signature")).contentEquals(b(resp, "artifact")) }
        check("response text") { ArtifactText.decode(resp["text"].asString).contentEquals(b(resp, "artifact")) }
        check("response hash") { WireCodec.sha256(b(resp, "artifact")).contentEquals(b(resp, "hash")) }
        check("response strict decode + signature") { WireCodec.decodeArtifact(b(resp, "artifact")).let { it.kind == "response" && it.signatureValid && it.invitationHash()!!.contentEquals(b(inv, "hash")) } }
        check("relationship id") { WireCodec.relationshipId(b(inv, "hash"), b(resp, "hash")).contentEquals(unhex(root["relationship_id"].asString)) }
        for (me in root["messages"].asJsonArray) {
            val m = me.asJsonObject; val n = "message " + m["name"].asString
            val toRes = m["direction"].asString == "initiator->responder"
            val (s, r) = if (toRes) ini to res else res to ini
            check("$n inner payload") {
                WireCodec.messagePayload(ctx, unhex(root["relationship_id"].asString), b(s, "identity_id"), b(r, "identity_id"),
                    b(m, "message_id"), b(m, "application_payload")).contentEquals(b(m, "inner_payload"))
            }
            check("$n signature") { Ed25519Sign(b(s, "ed25519_seed")).sign(WireCodec.sigStructure(b(m, "inner_payload"))).contentEquals(b(m, "signature")) }
            check("$n signed message") { WireCodec.coseSign1(b(m, "inner_payload"), b(m, "signature")).contentEquals(b(m, "signed_message")) }
            check("$n outer header / info") {
                WireCodec.outerHeader(b(r, "identity_id")).contentEquals(b(m, "outer_header")) && WireCodec.hpkeInfo(b(r, "identity_id")).contentEquals(b(m, "hpke_info"))
            }
            check("$n deterministic HPKE reproduces enc/ct") {
                val (e, c) = deterministicSeal(b(r, "x25519_public"), b(m, "hpke_info"), b(m, "signed_message"), b(m, "hpke_ikmE"))
                e.contentEquals(b(m, "enc")) && c.contentEquals(b(m, "ciphertext")) && m["hpke_aad"].asString.isEmpty()
            }
            check("$n envelope") { WireCodec.envelope(b(r, "identity_id"), b(m, "enc") + b(m, "ciphertext")).contentEquals(b(m, "envelope")) }
            check("$n Tink opens envelope") { openRaw(r, b(m, "envelope"), b(s, "ed25519_public"), root).contentEquals(b(m, "signed_message")) }
            check("$n content digest") { WireCodec.sha256(b(m, "inner_payload")).contentEquals(b(m, "content_digest")) }
        }
        for (ne in root["negative"].asJsonArray) {
            val o = ne.asJsonObject; val n = "negative " + o["name"].asString; val bytes = b(o, "hex")
            check(n) {
                when (o["kind"].asString) {
                    "artifact" -> try {
                        val a = WireCodec.decodeArtifact(bytes)
                        !a.signatureValid
                    } catch (e: E2eeException) { true }
                    "envelope" -> try { openRaw(res, bytes, b(ini, "ed25519_public"), root); false } catch (e: Exception) { true }
                    else -> false
                }
            }
        }
        return Report(pass, fails)
    }

    internal fun jsonOf(e: JsonElement) = e
}
