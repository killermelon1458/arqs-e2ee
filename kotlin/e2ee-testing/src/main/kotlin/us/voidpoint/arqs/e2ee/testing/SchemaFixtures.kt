package us.voidpoint.arqs.e2ee.testing

import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.X25519
import com.google.gson.JsonArray
import com.google.gson.JsonNull
import com.google.gson.JsonObject
import us.voidpoint.arqs.e2ee.ArtifactText
import us.voidpoint.arqs.e2ee.codec.WireCodec
import us.voidpoint.arqs.e2ee.testing.VectorSupport.hex
import us.voidpoint.arqs.e2ee.testing.VectorSupport.seed
import us.voidpoint.arqs.e2ee.testing.VectorSupport.unhex
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.Path

/**
 * TEST-ONLY Kotlin generator of `test-vectors/v1/SCHEMA.md`-conformant fixtures, written to
 * `test-vectors/v1/generated/kotlin/`. Byte-for-byte reproducible.
 *
 * `valid.json` uses the SCHEMA.md seed convention and the same public labels as the spec corpus, so
 * every derived value is independently reproduced here with Tink (X25519/Ed25519), the core
 * [WireCodec] encoders and BouncyCastle deterministic HPKE (DeriveKeyPair(ikmE)); the corpus test
 * compares it with `test-vectors/v1/valid.json`. `negative-artifacts.json` and
 * `negative-envelopes.json` contain Kotlin-crafted cases (ids prefixed `kt-`) whose expectations
 * follow PROTOCOL_V1.md; cases marked "Rev 3" exercise the approved pre-deferral rule.
 */
public object SchemaFixtures {
    public const val SCHEMA_ID: String = "arqs-e2ee-v1/fixtures/1"
    public const val CTX: String = "org.arqs.e2ee.test-vectors"
    private const val NOTICE = "ALL PRIVATE KEYS, SEEDS AND EPHEMERAL SECRETS IN THIS FILE ARE PUBLIC, TEST-ONLY VALUES " +
        "DERIVED FROM FIXED LABELS. NEVER USE THEM OUTSIDE TESTS."

    // ------------------------------------------------------------------ minimal CBOR (crafting only)

    private class C {
        private val o = ByteArrayOutputStream()
        fun head(major: Int, n: Long): C {
            val m = major shl 5
            when {
                n < 24 -> o.write(m or n.toInt())
                n < 0x100 -> { o.write(m or 24); o.write(n.toInt()) }
                n < 0x10000 -> { o.write(m or 25); o.write((n shr 8).toInt()); o.write(n.toInt() and 0xff) }
                else -> { o.write(m or 26); for (s in intArrayOf(24, 16, 8, 0)) o.write(((n shr s) and 0xff).toInt()) }
            }
            return this
        }
        fun arr(n: Int) = head(4, n.toLong())
        fun uint(n: Long) = head(0, n)
        fun bstr(b: ByteArray) = head(2, b.size.toLong()).raw(b)
        fun tstr(s: String) = s.toByteArray(Charsets.UTF_8).let { head(3, it.size.toLong()).raw(it) }
        fun raw(b: ByteArray): C { o.write(b); return this }
        fun bytes(): ByteArray = o.toByteArray()
    }

    // ------------------------------------------------------------------ identities and objects

    private class Ident(val name: String, xLabel: String, edLabel: String) {
        val xsk = seed(xLabel); val edSeed = seed(edLabel)
        val x: ByteArray = X25519.publicFromPrivate(xsk)
        val ed: ByteArray = Ed25519Sign.KeyPair.newKeyPairFromSeed(edSeed).publicKey
        val identity: ByteArray = WireCodec.encodeIdentity(x, ed)
        val hashInput: ByteArray = C().arr(3).tstr("arqs-e2ee.identity").uint(1).raw(identity).bytes()
        val id: ByteArray = WireCodec.identityId(x, ed)
        fun sign(m: ByteArray): ByteArray = Ed25519Sign(edSeed).sign(m)
        fun json() = JsonObject().apply {
            addProperty("context", CTX); addProperty("x25519_private", hex(xsk)); addProperty("ed25519_private_seed", hex(edSeed))
            addProperty("x25519_public", hex(x)); addProperty("ed25519_public", hex(ed)); addProperty("identity_cbor", hex(identity))
            addProperty("identity_hash_input", hex(hashInput)); addProperty("identity_id", hex(id))
        }
    }

    private val A = Ident("A", "identity A x25519", "identity A ed25519")
    private val B = Ident("B", "identity B x25519", "identity B ed25519")
    private val Cc = Ident("C", "identity C x25519", "identity C ed25519")
    private val M = Ident("M", "identity M (unrelated signer) x25519", "identity M ed25519")

    private class Signed(val payload: ByteArray, val signature: ByteArray) {
        val sigStructure: ByteArray = WireCodec.sigStructure(payload)
        val bytes: ByteArray = WireCodec.coseSign1(payload, signature)
        fun json(text: Boolean = false) = JsonObject().apply {
            addProperty("payload_cbor", hex(payload)); addProperty("protected", "a10132"); addProperty("unprotected", "a0")
            addProperty("external_aad", ""); addProperty("sig_structure", hex(sigStructure)); addProperty("signature", hex(signature))
            addProperty("signed_bytes", hex(bytes)); addProperty("sha256", hex(WireCodec.sha256(bytes)))
            if (text) addProperty("text", ArtifactText.encode(bytes))
        }
    }

    private fun sign1(signer: Ident, payload: ByteArray) = Signed(payload, signer.sign(WireCodec.sigStructure(payload)))
    private fun invitation(inviter: Ident, label: String): Pair<ByteArray, Signed> {
        val id = seed("invitation id $label")
        return id to sign1(inviter, WireCodec.invitationPayload(id, CTX, inviter.x, inviter.ed))
    }
    private fun response(responder: Ident, invId: ByteArray, inv: Signed) =
        sign1(responder, WireCodec.responsePayload(invId, WireCodec.sha256(inv.bytes), CTX, responder.x, responder.ed))

    private val INV = invitation(A, "A->B")
    private val RESP = response(B, INV.first, INV.second)
    private val IH = WireCodec.sha256(INV.second.bytes)
    private val RH = WireCodec.sha256(RESP.bytes)
    private val REL = WireCodec.relationshipId(IH, RH)
    private val INV2 = invitation(Cc, "C->B")
    private val RESP2 = response(B, INV2.first, INV2.second)
    private val REL2 = WireCodec.relationshipId(WireCodec.sha256(INV2.second.bytes), WireCodec.sha256(RESP2.bytes))
    private val RESP_C = response(Cc, INV.first, INV.second)
    private val BINV = invitation(B, "B pending")
    private val CINV = invitation(Cc, "C pending")

    private class Msg(
        val label: String, val s: Ident, val r: Ident, val rel: ByteArray, val mid: ByteArray, val payload: ByteArray, ikmLabel: String,
    ) {
        val inner: ByteArray = WireCodec.messagePayload(CTX, rel, s.id, r.id, mid, payload)
        val signed = sign1(s, inner)
        val info: ByteArray = WireCodec.hpkeInfo(r.id)
        val ikm: ByteArray = seed("hpke ikmE $ikmLabel")
        val eph: Pair<ByteArray, ByteArray> = VectorSupport.deriveEphemeral(ikm)
        val encCt: Pair<ByteArray, ByteArray> = VectorSupport.deterministicSeal(r.x, info, signed.bytes, ikm)
        val envelope: ByteArray = WireCodec.envelope(r.id, encCt.first + encCt.second)
        fun json() = JsonObject().apply {
            addProperty("label", label); addProperty("sender", s.name); addProperty("recipient", r.name)
            addProperty("relationship_id", hex(rel)); addProperty("message_id", hex(mid)); addProperty("application_payload", hex(payload))
            addProperty("inner_message_cbor", hex(inner)); add("signed_message", signed.json())
            addProperty("outer_header_cbor", hex(WireCodec.outerHeader(r.id))); addProperty("hpke_info", hex(info)); addProperty("hpke_aad", "")
            add("hpke_suite", JsonObject().apply { addProperty("mode", 0); addProperty("kem_id", 32); addProperty("kdf_id", 1); addProperty("aead_id", 2) })
            addProperty("hpke_ikm_e", hex(ikm)); addProperty("hpke_sk_e", hex(eph.first)); addProperty("hpke_pk_e", hex(eph.second))
            addProperty("enc", hex(encCt.first)); addProperty("ct", hex(encCt.second)); addProperty("enc_and_ct", hex(encCt.first + encCt.second))
            addProperty("envelope", hex(envelope)); addProperty("envelope_sha256", hex(WireCodec.sha256(envelope)))
            add("replay_key", JsonObject().apply {
                addProperty("local_identity_id", hex(r.id)); addProperty("relationship_id", hex(rel))
                addProperty("sender_identity_id", hex(s.id)); addProperty("message_id", hex(mid))
            })
            addProperty("replay_digest", hex(WireCodec.sha256(inner)))
        }
    }

    private fun msg(s: Ident, r: Ident, rel: ByteArray, label: String, payload: ByteArray, mid: ByteArray? = null, ikmLabel: String? = null) =
        Msg(label, s, r, rel, mid ?: seed("message id $label", 16), payload, ikmLabel ?: label)

    private val M1 = msg(A, B, REL, "m1 A->B", "hello B, from A (public test-only payload)".toByteArray())
    private val M2 = msg(B, A, REL, "m2 B->A", ByteArray(256) { it.toByte() })
    private val M3 = msg(A, B, REL, "m3 A->B empty", ByteArray(0))
    private val M1_REENC = msg(A, B, REL, "m1 A->B", M1.payload, M1.mid, "m1 re-encryption")
    private val M1_CONFLICT = msg(A, B, REL, "m1 conflict", "different content, same message id".toByteArray(), M1.mid)
    private val M_CB = msg(Cc, B, REL2, "m4 C->B same id as m1", M1.payload, M1.mid)
    private val M64 = msg(A, B, REL, "m5 A->B 64 bytes", ByteArray(64) { 0x41 })
    private val M65 = msg(A, B, REL, "m6 A->B 65 bytes", ByteArray(65) { 0x42 })

    private fun common(o: JsonObject) {
        o.addProperty("schema", SCHEMA_ID); o.addProperty("notice", NOTICE); o.addProperty("spec", "PROTOCOL_V1.md Draft Revision 4")
        o.add("generator", JsonObject().apply {
            addProperty("command", "cd kotlin && ./gradlew :e2ee-testing:generateFixtures")
            add("versions", JsonObject().apply {
                addProperty("generator", "kotlin e2ee-testing SchemaFixtures"); addProperty("tink", "1.24.0")
                addProperty("bouncycastle", "1.87"); addProperty("gson", "2.13.2")
            })
        })
    }

    private fun valid(): JsonObject = JsonObject().apply {
        common(this)
        addProperty("context", CTX)
        add("identities", JsonObject().apply { for (i in listOf(A, B, Cc, M)) add(i.name, i.json()) })
        add("identity_roles", JsonObject().apply {
            addProperty("A", "initiator"); addProperty("B", "responder/receiver"); addProperty("C", "third party")
            addProperty("M", "unrelated signer (never trusted)")
        })
        add("invitation", JsonObject().apply {
            addProperty("initiator", "A"); addProperty("invitation_id", hex(INV.first))
            for ((k, v) in INV.second.json(text = true).entrySet()) add(k, v)
            addProperty("invitation_hash", hex(IH))
        })
        add("response", JsonObject().apply {
            addProperty("responder", "B"); addProperty("invitation_id", hex(INV.first)); addProperty("invitation_hash", hex(IH))
            for ((k, v) in RESP.json(text = true).entrySet()) add(k, v)
            addProperty("response_hash", hex(RH))
        })
        add("relationship", JsonObject().apply {
            addProperty("initiator", "A"); addProperty("responder", "B")
            addProperty("hash_input", hex(C().arr(4).tstr("arqs-e2ee.relationship").uint(1).bstr(IH).bstr(RH).bytes()))
            addProperty("relationship_id", hex(REL)); addProperty("profile", WireCodec.PROFILE)
        })
        add("relationship_2", JsonObject().apply {
            addProperty("initiator", "C"); addProperty("responder", "B")
            add("invitation", JsonObject().apply { addProperty("invitation_id", hex(INV2.first)); for ((k, v) in INV2.second.json().entrySet()) add(k, v) })
            add("response", RESP2.json()); addProperty("relationship_id", hex(REL2))
        })
        add("pending_invitations", JsonObject().apply {
            for ((n, p) in listOf("B" to BINV, "C" to CINV)) add(n, JsonObject().apply {
                addProperty("invitation_id", hex(p.first)); for ((k, v) in p.second.json(text = true).entrySet()) add(k, v)
            })
        })
        add("extra_artifacts", JsonObject().apply {
            add("response_from_C", JsonObject().apply {
                addProperty("responder", "C"); addProperty("invitation_id", hex(INV.first))
                for ((k, v) in RESP_C.json(text = true).entrySet()) add(k, v)
            })
        })
        add("messages", JsonArray().apply { add(M1.json()); add(M2.json()); add(M3.json()) })
        add("extra_messages", JsonObject().apply {
            add("m1_reencrypted", M1_REENC.json()); add("m1_conflict", M1_CONFLICT.json()); add("m4_c_to_b_same_id", M_CB.json())
            add("m5_64_bytes", M64.json()); add("m6_65_bytes", M65.json())
        })
        add("framing_checks", JsonObject().apply {
            addProperty("protected_header_cbor", "a10132"); addProperty("protected_as_bstr", "43a10132"); addProperty("empty_external_aad", "40")
            addProperty("empty_unprotected_map", "a0"); addProperty("tag18_array4_prefix", "d284")
            addProperty("sig_structure_synthetic", hex(WireCodec.sigStructure(byteArrayOf(0))))
        })
        add("states", JsonObject().apply {
            addProperty("B-fresh", "Receiver B: identity B (context $CTX) only; no relationships, no invitations, empty replay ledger.")
            addProperty("A-pending", "Receiver A: identity A with invitation `valid.invitation` PENDING (unexpired, reliable clock); no relationships.")
            addProperty("paired", "Both A and B hold relationship `valid.relationship.relationship_id` ACTIVE (A initiator, B responder) " +
                "with the pinned peer keys from the valid set; empty replay ledgers; no pending invitations.")
            addProperty("paired-plus-pending", "As `paired`, and the receiver additionally has its own invitation PENDING " +
                "(B: `valid.pending_invitations.B`; A: none used).")
            addProperty("paired-revoked", "As `paired`, but the receiver has REVOKED the relationship (tombstone retained); no pending invitations.")
            addProperty("paired-revoked-plus-pending", "As `paired-revoked`, and receiver B has `valid.pending_invitations.B` PENDING.")
            addProperty("B-unpaired-pending", "Receiver B: no relationships; B's own invitation `valid.pending_invitations.B` PENDING.")
            addProperty("C-fresh", "Receiver C: identity C only; no relationships or invitations.")
            addProperty("C-unpaired-pending", "Receiver C: no relationships; C's own invitation `valid.pending_invitations.C` PENDING.")
            addProperty("B-two-relationships", "Receiver B holds both `valid.relationship` (with A) and `valid.relationship_2` (with C) ACTIVE.")
        })
    }

    // ------------------------------------------------------------------ negative cases (Kotlin-crafted)

    private val L = BigInteger.ONE.shiftLeft(252) + BigInteger("27742317777372353535851937790883648493")
    private val P = BigInteger.ONE.shiftLeft(255) - BigInteger.valueOf(19)
    private fun le32(x: BigInteger) = x.toByteArray().reversedArray().copyOf(32)
    private fun sPlusL(sig: ByteArray) = sig.copyOf(32) + le32(BigInteger(1, sig.copyOfRange(32, 64).reversedArray()) + L)

    private class CaseBuilder {
        val cases = JsonArray()
        fun add(
            id: String, desc: String, op: String, receiver: String, state: String, input: ByteArray,
            expected: JsonObject, defects: List<String>, refs: List<String>, sigValid: Boolean?, notes: String? = null,
        ) = cases.add(JsonObject().apply {
            addProperty("id", id); addProperty("description", desc); addProperty("operation", op)
            addProperty("receiver", receiver); addProperty("state", state); addProperty("input_hex", hex(input))
            add("expected", expected)
            add("defects", JsonArray().also { a -> defects.forEach(a::add) }); add("spec_refs", JsonArray().also { a -> refs.forEach(a::add) })
            if (sigValid == null) add("signature_valid", JsonNull.INSTANCE) else addProperty("signature_valid", sigValid)
            if (notes != null) addProperty("notes", notes)
        })
    }

    private fun exp(key: String, value: String, hints: List<String>, stage: String? = null, rejectedBy: List<String>? = null) = JsonObject().apply {
        addProperty(key, value); add("category_hint", JsonArray().also { a -> hints.forEach(a::add) })
        if (stage != null) addProperty("stage", stage)
        if (rejectedBy != null) add("rejected_by", JsonArray().also { a -> rejectedBy.forEach(a::add) })
    }
    private fun rej(hints: List<String>, stage: String, rejectedBy: List<String>? = null) = exp("result", "reject", hints, stage, rejectedBy)
    private fun out(o: String, hints: List<String>, stage: String? = null) = exp("outcome", o, hints, stage)

    private fun cose(protected: ByteArray, unprotected: ByteArray, payload: ByteArray, sig: ByteArray, tag: ByteArray = byteArrayOf(0xd2.toByte())) =
        tag + C().arr(4).bstr(protected).raw(unprotected).bstr(payload).bstr(sig).bytes()

    private fun invPayloadWith(x: ByteArray = A.x, ed: ByteArray = A.ed, version: Long = 1, profile: String = WireCodec.PROFILE): ByteArray =
        C().arr(6).tstr("arqs-e2ee.invitation").uint(version).bstr(INV.first).tstr(CTX)
            .arr(3).uint(1).bstr(x).bstr(ed).arr(1).tstr(profile).bytes()

    private fun artifactCases(): JsonArray {
        val k = CaseBuilder()
        val inv = INV.second
        val acc = "accept-invitation"
        fun a(id: String, d: String, bytes: ByteArray, e: JsonObject, defects: List<String>, refs: List<String>, sig: Boolean?, notes: String? = null) =
            k.add("kt-$id", d, acc, "B", "B-fresh", bytes, e, defects, refs, sig, notes)
        val sigOver = { protected: ByteArray -> A.sign(C().arr(4).tstr("Signature1").bstr(protected).bstr(ByteArray(0)).bstr(inv.payload).bytes()) }
        a("inv-alg-minus8", "protected {1: -8}, validly signed over it", cose(unhex("a10127"), unhex("a0"), inv.payload, sigOver(unhex("a10127"))),
            rej(listOf("INVALID_ARTIFACT"), "structure"), listOf("alg -8"), listOf("s3", "s4.2"), true)
        a("inv-untagged", "untagged COSE_Sign1", cose(unhex("a10132"), unhex("a0"), inv.payload, inv.signature, ByteArray(0)),
            rej(listOf("INVALID_ARTIFACT"), "structure"), listOf("untagged"), listOf("s4.2"), true)
        a("inv-tag-98", "tag 98 (COSE_Sign) instead of 18", cose(unhex("a10132"), unhex("a0"), inv.payload, inv.signature, unhex("d862")),
            rej(listOf("INVALID_ARTIFACT"), "structure"), listOf("wrong tag"), listOf("s4.2"), true)
        a("inv-protected-extra-kid", "protected header with an extra kid, validly signed", cose(unhex("a201320441aa"), unhex("a0"), inv.payload, sigOver(unhex("a201320441aa"))),
            rej(listOf("INVALID_ARTIFACT"), "structure"), listOf("extra protected header"), listOf("s4.2"), true)
        a("inv-unprotected-kid", "non-empty unprotected header", cose(unhex("a10132"), unhex("a10441aa"), inv.payload, inv.signature),
            rej(listOf("INVALID_ARTIFACT"), "structure"), listOf("unprotected header"), listOf("s4.2"), true)
        a("inv-detached", "detached payload (nil)", unhex("d28443a10132a0f6") + C().bstr(inv.signature).bytes(),
            rej(listOf("INVALID_ARTIFACT"), "structure"), listOf("detached payload"), listOf("s4.2"), null)
        a("inv-trailing-byte", "valid invitation followed by 0x00", inv.bytes + byteArrayOf(0),
            rej(listOf("INVALID_ARTIFACT"), "structure"), listOf("trailing bytes"), listOf("s4.1"), true)
        a("inv-sig-S-plus-L", "signature S replaced by S + L", WireCodec.coseSign1(inv.payload, sPlusL(inv.signature)),
            rej(listOf("INVALID_SIGNATURE"), "signature"), listOf("S >= L"), listOf("s5.1"), false)
        a("inv-sig-bitflip", "one bit of R flipped", WireCodec.coseSign1(inv.payload, inv.signature.copyOf().also { it[5] = (it[5].toInt() xor 1).toByte() }),
            rej(listOf("INVALID_SIGNATURE"), "signature"), listOf("bad signature"), listOf("s5.1"), false)
        val ident = unhex("01" + "00".repeat(31))
        a("inv-small-order-A-and-R", "A = R = identity point, S = 0: both Ed25519 equations hold", WireCodec.coseSign1(invPayloadWith(ed = ident), ident + ByteArray(32)),
            rej(listOf("INVALID_KEY", "INVALID_SIGNATURE"), "identity"), listOf("small-order A", "small-order R"), listOf("s5.1"), false,
            "a cofactored or cofactorless verifier without small-order checks accepts it")
        a("inv-A-noncanonical-y", "Ed25519 A with y = p + 1 (non-canonical)", WireCodec.coseSign1(invPayloadWith(ed = unhex("ee" + "ff".repeat(30) + "7f")), inv.signature),
            rej(listOf("INVALID_KEY"), "identity"), listOf("non-canonical A"), listOf("s5.1"), false)
        val xBad = linkedMapOf(
            "u0" to le32(BigInteger.ZERO), "u1" to le32(BigInteger.ONE), "p-minus-1" to le32(P - BigInteger.ONE),
            "order8-a" to unhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            "order8-b" to unhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
            "p" to le32(P), "p-plus-1" to le32(P + BigInteger.ONE), "2p255-minus-1" to le32(BigInteger.ONE.shiftLeft(255) - BigInteger.ONE),
            "valid-bit255" to A.x.copyOf().also { it[31] = (it[31].toInt() or 0x80).toByte() },
        )
        for ((n, x) in xBad) {
            a("inv-x25519-$n", "identity X25519 key $n, correctly self-signed (only the X25519 check rejects it)",
                sign1(A, invPayloadWith(x = x)).bytes, rej(listOf("INVALID_KEY"), "identity"), listOf("bad X25519 identity key"), listOf("s5.1"), true)
        }
        a("inv-version-2", "invitation artifact_version 2, correctly signed", sign1(A, invPayloadWith(version = 2)).bytes,
            rej(listOf("UNSUPPORTED_VERSION"), "structure"), listOf("version"), listOf("s6.1", "s13"), true)
        a("inv-profile-unknown", "supported_profiles [\"hpke-ed25519.v9\"], correctly signed", sign1(A, invPayloadWith(profile = "hpke-ed25519.v9")).bytes,
            rej(listOf("UNSUPPORTED_PROFILE"), "structure"), listOf("profile"), listOf("s6.1"), true)
        // complete-pairing (receiver A, state A-pending)
        val wrongHash = sign1(B, WireCodec.responsePayload(INV.first, seed("kotlin unrelated hash"), CTX, B.x, B.ed))
        k.add("kt-resp-wrong-invitation-hash", "response bound to an unrelated invitation hash", "complete-pairing", "A", "A-pending", wrongHash.bytes,
            rej(listOf("PAIRING_CONFLICT"), "pairing", listOf("complete-pairing")), listOf("invitation hash"), listOf("s6.2"), true)
        k.add("kt-resp-S-plus-L", "valid response with S replaced by S + L", "complete-pairing", "A", "A-pending", WireCodec.coseSign1(RESP.payload, sPlusL(RESP.signature)),
            rej(listOf("INVALID_SIGNATURE"), "signature"), listOf("S >= L"), listOf("s5.1"), false)
        k.add("kt-resp-from-C-positive", "positive reference: a valid response from C completes A's pending invitation", "complete-pairing", "A", "A-pending",
            RESP_C.bytes, exp("result", "accept", emptyList()), emptyList(), listOf("s6.2"), true,
            "trust comes from the external approval of C's identity, not from the binding (s6.2)")
        return k.cases
    }

    private fun sealTo(r: Ident, signed: ByteArray, label: String, info: ByteArray = WireCodec.hpkeInfo(r.id), aad: ByteArray = ByteArray(0)): ByteArray {
        val (e, c) = VectorSupport.deterministicSeal(r.x, info, signed, seed("kotlin hpke ikmE $label"), aad)
        return WireCodec.envelope(r.id, e + c)
    }

    private fun envelopeCases(): JsonArray {
        val k = CaseBuilder()
        val op = "open-envelope"
        fun e(id: String, d: String, bytes: ByteArray, x: JsonObject, defects: List<String>, refs: List<String>, sig: Boolean?,
              state: String = "paired", notes: String? = null) = k.add("kt-$id", d, op, "B", state, bytes, x, defects, refs, sig, notes)
        val PR = "PERMANENT_REJECT"
        val good = M1.envelope
        val encCt = M1.encCt.first + M1.encCt.second
        e("env-valid-m1", "positive reference: valid.messages[0]", good, out("ACCEPTED", emptyList()), emptyList(), listOf("s8"), true)
        e("env-tag-bitflip", "last tag byte flipped", good.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() },
            out(PR, listOf("DECRYPTION_FAILED"), "hpke"), listOf("AEAD"), listOf("s8.1"), null)
        e("env-header-recipient-A", "outer recipient = A's fingerprint", WireCodec.envelope(A.id, encCt),
            out(PR, listOf("WRONG_RECIPIENT"), "outer"), listOf("recipient"), listOf("s8.1"), null)
        e("env-header-version-2", "outer header version 2", C().arr(2).arr(3).uint(2).tstr(WireCodec.PROFILE).bstr(B.id).bstr(encCt).bytes(),
            out(PR, listOf("UNSUPPORTED_VERSION"), "outer"), listOf("version"), listOf("s8.1"), null)
        e("env-enc-ct-47", "enc||ct of 47 bytes", WireCodec.envelope(B.id, encCt.copyOf(47)),
            out(PR, listOf("INVALID_ARTIFACT"), "outer"), listOf("length"), listOf("s8"), null)
        e("env-trailing-byte", "valid envelope followed by 0x00", good + byteArrayOf(0),
            out(PR, listOf("INVALID_ARTIFACT"), "outer"), listOf("trailing bytes"), listOf("s4.1"), null)
        val bad = linkedMapOf(
            "u0" to le32(BigInteger.ZERO), "u1" to le32(BigInteger.ONE), "p-minus-1" to le32(P - BigInteger.ONE),
            "order8-a" to unhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            "order8-b" to unhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
            "p" to le32(P), "p-plus-1" to le32(P + BigInteger.ONE), "2p255-minus-1" to le32(BigInteger.ONE.shiftLeft(255) - BigInteger.ONE),
            "valid-bit255" to M1.encCt.first.copyOf().also { it[31] = (it[31].toInt() or 0x80).toByte() },
        )
        for ((n, x) in bad) e("env-enc-$n", "enc replaced by $n (rest of m1 unchanged)", WireCodec.envelope(B.id, x + M1.encCt.second),
            out(PR, listOf("INVALID_KEY", "DECRYPTION_FAILED"), "hpke"), listOf("bad enc"), listOf("s5.1", "s8.1"), true,
            notes = "for valid-bit255 a masking provider decrypts m1 successfully; strict enc validation must reject first")
        e("env-info-other-recipient", "HPKE info built for A's fingerprint", sealTo(B, M1.signed.bytes, "info A", WireCodec.hpkeInfo(A.id)),
            out(PR, listOf("DECRYPTION_FAILED"), "hpke"), listOf("info"), listOf("s8"), true)
        e("env-aad-nonempty", "HPKE AAD = 0x01", sealTo(B, M1.signed.bytes, "aad", aad = byteArrayOf(1)),
            out(PR, listOf("DECRYPTION_FAILED"), "hpke"), listOf("aad"), listOf("s8"), true)
        fun inner(signer: Ident, rel: ByteArray = REL, sender: ByteArray = A.id, recipient: ByteArray = B.id, ctx: String = CTX, payload: ByteArray = "kt".toByteArray()) =
            sign1(signer, WireCodec.messagePayload(ctx, rel, sender, recipient, seed("kotlin neg message id", 16), payload))
        e("env-inner-signed-by-C", "inner claims sender A but is signed by C", sealTo(B, inner(Cc).bytes, "signed by C"),
            out(PR, listOf("INVALID_SIGNATURE"), "signature"), listOf("signer"), listOf("s8.1"), false)
        val ok = inner(A)
        e("env-inner-S-plus-L", "inner signature S + L", sealTo(B, WireCodec.coseSign1(ok.payload, sPlusL(ok.signature)), "S+L"),
            out(PR, listOf("INVALID_SIGNATURE"), "signature"), listOf("S >= L"), listOf("s5.1"), false)
        e("env-inner-ctx-other", "inner context org.arqs.e2ee.other", sealTo(B, inner(A, ctx = "org.arqs.e2ee.other").bytes, "ctx"),
            out(PR, listOf("CONTEXT_MISMATCH"), "inner"), listOf("context"), listOf("s8.1"), true)
        e("env-inner-recipient-A", "inner recipient = A", sealTo(B, inner(A, recipient = A.id).bytes, "recipient A"),
            out(PR, listOf("WRONG_RECIPIENT"), "inner"), listOf("recipient"), listOf("s8.1"), true)
        // unknown relationship: deferral eligibility and the Rev 3 pre-deferral rule
        val unk = seed("kotlin unknown relationship")
        val mUnk = inner(M, rel = unk, sender = M.id)
        e("env-unknown-rel-no-pending", "unknown relationship, signer M, no pending invitation", sealTo(B, mUnk.bytes, "unk np"),
            out(PR, listOf("UNKNOWN_PEER"), "trust"), listOf("unknown relationship"), listOf("s8.2"), true, state = "B-fresh")
        e("env-unknown-rel-pending", "unknown relationship, signer M, B has a pending invitation", sealTo(B, mUnk.bytes, "unk p"),
            out("PAIRING_DEFERRED", emptyList(), "trust"), listOf(), listOf("s8.2"), true, state = "B-unpaired-pending")
        val rev3 = "Rev 3 pre-deferral rule: key-independent signature encoding checks precede PAIRING_DEFERRED"
        e("env-unknown-rel-pending-S-plus-L", "unknown relationship + pending invitation, but signature S + L",
            sealTo(B, WireCodec.coseSign1(mUnk.payload, sPlusL(mUnk.signature)), "unk S+L"),
            out(PR, listOf("INVALID_SIGNATURE"), "signature"), listOf("S >= L"), listOf("s5.1", "s8.2"), false, state = "B-unpaired-pending", notes = rev3)
        val identR = unhex("01" + "00".repeat(31))
        e("env-unknown-rel-pending-small-order-R", "unknown relationship + pending invitation, R = identity point",
            sealTo(B, WireCodec.coseSign1(mUnk.payload, identR + mUnk.signature.copyOfRange(32, 64)), "unk R"),
            out(PR, listOf("INVALID_SIGNATURE"), "signature"), listOf("small-order R"), listOf("s5.1", "s8.2"), false, state = "B-unpaired-pending", notes = rev3)
        e("env-unknown-rel-pending-noncanonical-R", "unknown relationship + pending invitation, R with y = p + 1",
            sealTo(B, WireCodec.coseSign1(mUnk.payload, unhex("ee" + "ff".repeat(30) + "7f") + mUnk.signature.copyOfRange(32, 64)), "unk ncR"),
            out(PR, listOf("INVALID_SIGNATURE"), "signature"), listOf("non-canonical R"), listOf("s5.1", "s8.2"), false, state = "B-unpaired-pending", notes = rev3)
        e("env-revoked-tombstone-plus-pending", "relationship revoked at B (tombstone matches inner relationship ID) while B has a pending invitation", good,
            out(PR, listOf("PEER_REVOKED"), "trust"), listOf("revoked"), listOf("s8.2"), true, state = "paired-revoked-plus-pending")
        e("env-revoked-sender-new-relationship-pending", "sender A whose relationship B revoked, new unknown relationship ID, B pending: deferral (sender ID is not a reject key)",
            sealTo(B, inner(A, rel = seed("kotlin re-pair relationship")).bytes, "repair"),
            out("PAIRING_DEFERRED", emptyList(), "trust"), listOf(), listOf("s8.2"), true, state = "paired-revoked-plus-pending",
            notes = "Rev 3: only a tombstone whose ID equals the inner relationship_id rejects; a revoked peer may re-pair")
        return k.cases
    }

    /** Generates every Kotlin fixture document: file name -> JSON text (byte-for-byte reproducible). */
    @JvmStatic
    public fun generate(): Map<String, String> {
        val art = JsonObject().apply { common(this); add("cases", artifactCases()) }
        val env = JsonObject().apply { common(this); add("cases", envelopeCases()) }
        return linkedMapOf(
            "valid.json" to SchemaVectors.pretty(valid()) + "\n",
            "negative-artifacts.json" to SchemaVectors.pretty(art) + "\n",
            "negative-envelopes.json" to SchemaVectors.pretty(env) + "\n",
        )
    }

    /** Writes [generate] into [dir] (created if needed). */
    @JvmStatic
    public fun write(dir: Path) {
        Files.createDirectories(dir)
        for ((n, t) in generate()) Files.write(dir.resolve(n), t.toByteArray(Charsets.UTF_8))
    }

    /** `./gradlew :e2ee-testing:generateFixtures` entry point: `main(<output dir>)`. */
    @JvmStatic
    public fun main(args: Array<String>) {
        require(args.size == 1) { "usage: SchemaFixtures <output dir>" }
        write(java.nio.file.Paths.get(args[0]))
    }
}
