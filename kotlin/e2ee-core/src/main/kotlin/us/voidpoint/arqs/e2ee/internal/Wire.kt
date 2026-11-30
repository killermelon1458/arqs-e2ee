package us.voidpoint.arqs.e2ee.internal

import us.voidpoint.arqs.e2ee.ApplicationContext
import us.voidpoint.arqs.e2ee.ErrorCategory
import java.security.MessageDigest

/**
 * Exact encoders/decoders for every PROTOCOL_V1.md Appendix A shape and every Appendix B
 * derivation. Decoders consume exactly one canonical value (trailing bytes rejected) and return
 * the raw embedded bytes so that hashes and signatures use the bytes actually received.
 */
internal object Wire {
    const val PROFILE = "hpke-ed25519.v1"
    const val D_IDENTITY = "arqs-e2ee.identity"
    const val D_INVITATION = "arqs-e2ee.invitation"
    const val D_RESPONSE = "arqs-e2ee.response"
    const val D_RELATIONSHIP = "arqs-e2ee.relationship"
    const val D_MESSAGE = "arqs-e2ee.message"
    const val D_HPKE = "arqs-e2ee.hpke"
    const val SIG1 = "Signature1"

    /** C({1: -19}) */
    val PROTECTED: ByteArray = byteArrayOf(0xa1.toByte(), 0x01, 0x32)
    const val MAX_ARTIFACT_BYTES = 4096
    const val MAX_CONTEXT_BYTES = 128
    /** Minimum structural envelope ciphertext: enc(32) + tag(16). */
    const val MIN_ENC_CT = 48
    /** Fixed overhead allowance for signed message / envelope over the payload (§10). */
    const val OVERHEAD = 1024

    fun sha256(vararg parts: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        for (p in parts) md.update(p)
        return md.digest()
    }

    // ------------------------------------------------------------------ identity

    fun writeIdentity(w: CborWriter, x: ByteArray, ed: ByteArray): CborWriter =
        w.array(3).uint(1).bytes(x).bytes(ed)

    fun encodeIdentity(x: ByteArray, ed: ByteArray): ByteArray = writeIdentity(CborWriter(), x, ed).toByteArray()

    fun identityId(x: ByteArray, ed: ByteArray): ByteArray =
        sha256(writeIdentity(CborWriter().array(3).text(D_IDENTITY).uint(1), x, ed).toByteArray())

    fun isAcceptableIdentityKeys(x: ByteArray?, ed: ByteArray?): Boolean =
        X25519Policy.isAcceptable(x) && Ed25519Policy.isAcceptablePoint(ed)

    class RawIdentity(val x: ByteArray, val ed: ByteArray)

    private fun readIdentity(r: CborReader): RawIdentity {
        r.expectArray(3)
        expectVersion(r)
        val x = r.readBytesExact(32)
        val ed = r.readBytesExact(32)
        if (!isAcceptableIdentityKeys(x, ed)) throw CodecException(ErrorCategory.INVALID_KEY, "identity key fails strict validation")
        return RawIdentity(x, ed)
    }

    private fun expectVersion(r: CborReader) {
        if (!r.peekIsUint()) invalid("version must be an unsigned integer")
        if (r.readUint() != 1L) throw CodecException(ErrorCategory.UNSUPPORTED_VERSION, "unsupported version")
    }

    private fun readProfile(r: CborReader) {
        if (r.readText(64) != PROFILE) throw CodecException(ErrorCategory.UNSUPPORTED_PROFILE, "unsupported profile")
    }

    private fun readContext(r: CborReader): String {
        val c = r.readText(MAX_CONTEXT_BYTES)
        if (!ApplicationContext.isValid(c)) invalid("invalid application context")
        return c
    }

    // ------------------------------------------------------------------ COSE_Sign1 (§4.2)

    fun sigStructure(payload: ByteArray): ByteArray =
        CborWriter(payload.size + 32).array(4).text(SIG1).bytes(PROTECTED).bytes(ByteArray(0)).bytes(payload).toByteArray()

    fun encodeCoseSign1(payload: ByteArray, signature: ByteArray): ByteArray {
        require(signature.size == 64)
        return CborWriter(payload.size + 80).tag(18).array(4).bytes(PROTECTED)
            .raw(byteArrayOf(0xa0.toByte())).bytes(payload).bytes(signature).toByteArray()
    }

    class CoseSign1(val payload: ByteArray, val signature: ByteArray)

    fun decodeCoseSign1(bytes: ByteArray, maxPayload: Int): CoseSign1 {
        val r = CborReader(bytes)
        r.expectTag(18)
        r.expectArray(4)
        val prot = r.readBytes(0, 16)
        if (!prot.contentEquals(PROTECTED)) invalid("protected header must be exactly {1: -19}")
        r.expectEmptyMap()
        val payload = r.readBytes(1, maxPayload)
        val sig = r.readBytesExact(64)
        r.expectEnd()
        return CoseSign1(payload, sig)
    }

    // ------------------------------------------------------------------ invitation (§6.1)

    class Invitation(val invitationId: ByteArray, val context: String, val identity: RawIdentity)

    fun encodeInvitationPayload(invitationId: ByteArray, context: String, x: ByteArray, ed: ByteArray): ByteArray {
        val w = CborWriter().array(6).text(D_INVITATION).uint(1).bytes(invitationId).text(context)
        writeIdentity(w, x, ed)
        return w.array(1).text(PROFILE).toByteArray()
    }

    // ------------------------------------------------------------------ response (§6.2)

    class Response(
        val invitationId: ByteArray, val invitationHash: ByteArray, val context: String, val identity: RawIdentity,
    )

    fun encodeResponsePayload(
        invitationId: ByteArray, invitationHash: ByteArray, context: String, x: ByteArray, ed: ByteArray,
    ): ByteArray {
        val w = CborWriter().array(7).text(D_RESPONSE).uint(1).bytes(invitationId).bytes(invitationHash).text(context)
        writeIdentity(w, x, ed)
        return w.text(PROFILE).toByteArray()
    }

    /** A decoded pairing payload: exactly one of [invitation] / [response] is set. */
    class PairingPayload(val invitation: Invitation?, val response: Response?)

    fun decodePairingPayload(payload: ByteArray): PairingPayload {
        val r = CborReader(payload)
        val n = r.readArrayLength(7)
        when (r.readText(32)) {
            D_INVITATION -> {
                expectVersion(r)
                if (n != 6) invalid("wrong invitation array length")
                val id = r.readBytesExact(32)
                val ctx = readContext(r)
                val ident = readIdentity(r)
                // supported_profiles: exactly the one-element array in V1.
                if (r.readArrayLength(16) != 1) throw CodecException(ErrorCategory.UNSUPPORTED_PROFILE, "profile list must have one element")
                readProfile(r)
                r.expectEnd()
                return PairingPayload(Invitation(id, ctx, ident), null)
            }
            D_RESPONSE -> {
                expectVersion(r)
                if (n != 7) invalid("wrong response array length")
                val id = r.readBytesExact(32)
                val h = r.readBytesExact(32)
                val ctx = readContext(r)
                val ident = readIdentity(r)
                readProfile(r)
                r.expectEnd()
                return PairingPayload(null, Response(id, h, ctx, ident))
            }
            else -> invalid("unsupported object type")
        }
    }

    fun relationshipId(invitationHash: ByteArray, responseHash: ByteArray): ByteArray =
        sha256(CborWriter().array(4).text(D_RELATIONSHIP).uint(1).bytes(invitationHash).bytes(responseHash).toByteArray())

    // ------------------------------------------------------------------ inner message (§7)

    class Message(
        val context: String, val relationshipId: ByteArray, val senderId: ByteArray,
        val recipientId: ByteArray, val messageId: ByteArray, val payload: ByteArray,
    )

    fun encodeMessagePayload(
        context: String, relationshipId: ByteArray, senderId: ByteArray, recipientId: ByteArray,
        messageId: ByteArray, payload: ByteArray,
    ): ByteArray = CborWriter(payload.size + 200).array(9).text(D_MESSAGE).uint(1).text(PROFILE).text(context)
        .bytes(relationshipId).bytes(senderId).bytes(recipientId).bytes(messageId).bytes(payload).toByteArray()

    fun decodeMessagePayload(bytes: ByteArray, maxPayload: Int): Message {
        val r = CborReader(bytes)
        val n = r.readArrayLength(16)
        r.expectText(D_MESSAGE)
        expectVersion(r)
        if (n != 9) invalid("wrong message array length")
        readProfile(r)
        val ctx = readContext(r)
        val rel = r.readBytesExact(32)
        val s = r.readBytesExact(32)
        val rc = r.readBytesExact(32)
        val mid = r.readBytesExact(16)
        // The input is already bounded by the caller; the declared length is still checked against
        // the remaining input before allocation, then against the configured payload policy.
        val p = r.readBytes(0, Int.MAX_VALUE)
        if (p.size > maxPayload) throw CodecException(ErrorCategory.PAYLOAD_TOO_LARGE, "payload exceeds configured limit")
        r.expectEnd()
        return Message(ctx, rel, s, rc, mid, p)
    }

    // ------------------------------------------------------------------ envelope (§8)

    fun outerHeader(recipientId: ByteArray): ByteArray =
        CborWriter().array(3).uint(1).text(PROFILE).bytes(recipientId).toByteArray()

    fun hpkeInfo(recipientId: ByteArray): ByteArray =
        CborWriter().array(2).text(D_HPKE).raw(outerHeader(recipientId)).toByteArray()

    fun encodeEnvelope(recipientId: ByteArray, encAndCt: ByteArray): ByteArray =
        CborWriter(encAndCt.size + 64).array(2).raw(outerHeader(recipientId)).bytes(encAndCt).toByteArray()

    class Envelope(val recipientId: ByteArray, val encAndCt: ByteArray)

    /** [maxEncCt] is the configured bound for the enc||ct byte string; checked before allocation. */
    fun decodeEnvelope(bytes: ByteArray, maxEncCt: Int): Envelope {
        val r = CborReader(bytes)
        r.expectArray(2)
        val hn = r.readArrayLength(16)
        expectVersion(r)
        if (hn != 3) invalid("wrong outer header length")
        readProfile(r)
        val rid = r.readBytesExact(32)
        val ec = try { r.readBytes(MIN_ENC_CT, maxEncCt) } catch (e: CodecException) {
            throw CodecException(ErrorCategory.INVALID_ARTIFACT, "envelope ciphertext length out of range")
        }
        r.expectEnd()
        return Envelope(rid, ec)
    }
}
