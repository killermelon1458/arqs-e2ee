package us.voidpoint.arqs.e2ee.codec

import us.voidpoint.arqs.e2ee.E2eeException
import us.voidpoint.arqs.e2ee.internal.CodecException
import us.voidpoint.arqs.e2ee.internal.Crypto
import us.voidpoint.arqs.e2ee.internal.Ed25519Policy
import us.voidpoint.arqs.e2ee.internal.Wire
import us.voidpoint.arqs.e2ee.internal.X25519Policy

/**
 * Stateless wire-level codec and derivations (PROTOCOL_V1.md §§4–8, Appendices A–B) for
 * conformance tooling, fixtures and diagnostics. It is wire-conformant only within these operations
 * and implements NO trust, pairing or replay state: decoding an artifact here never means it is
 * trusted. Production applications use [us.voidpoint.arqs.e2ee.E2ee]. No private-key operations.
 */
public object WireCodec {
    public const val PROFILE: String = Wire.PROFILE

    private inline fun <T> codec(block: () -> T): T = try { block() } catch (e: CodecException) {
        throw E2eeException(e.category, e.message ?: "invalid encoding")
    }

    @JvmStatic public fun sha256(data: ByteArray): ByteArray = Wire.sha256(data)
    @JvmStatic public fun encodeIdentity(x25519: ByteArray, ed25519: ByteArray): ByteArray = Wire.encodeIdentity(x25519, ed25519)
    @JvmStatic public fun identityId(x25519: ByteArray, ed25519: ByteArray): ByteArray = Wire.identityId(x25519, ed25519)
    @JvmStatic public fun relationshipId(invitationHash: ByteArray, responseHash: ByteArray): ByteArray = Wire.relationshipId(invitationHash, responseHash)
    @JvmStatic public fun sigStructure(payload: ByteArray): ByteArray = Wire.sigStructure(payload)
    @JvmStatic public fun coseSign1(payload: ByteArray, signature: ByteArray): ByteArray = Wire.encodeCoseSign1(payload, signature)
    @JvmStatic public fun outerHeader(recipientIdentityId: ByteArray): ByteArray = Wire.outerHeader(recipientIdentityId)
    @JvmStatic public fun hpkeInfo(recipientIdentityId: ByteArray): ByteArray = Wire.hpkeInfo(recipientIdentityId)
    @JvmStatic public fun envelope(recipientIdentityId: ByteArray, encAndCt: ByteArray): ByteArray = Wire.encodeEnvelope(recipientIdentityId, encAndCt)

    @JvmStatic public fun invitationPayload(invitationId: ByteArray, context: String, x25519: ByteArray, ed25519: ByteArray): ByteArray =
        Wire.encodeInvitationPayload(invitationId, context, x25519, ed25519)

    @JvmStatic public fun responsePayload(invitationId: ByteArray, invitationHash: ByteArray, context: String, x25519: ByteArray, ed25519: ByteArray): ByteArray =
        Wire.encodeResponsePayload(invitationId, invitationHash, context, x25519, ed25519)

    @JvmStatic public fun messagePayload(
        context: String, relationshipId: ByteArray, senderIdentityId: ByteArray, recipientIdentityId: ByteArray,
        messageId: ByteArray, applicationPayload: ByteArray,
    ): ByteArray = Wire.encodeMessagePayload(context, relationshipId, senderIdentityId, recipientIdentityId, messageId, applicationPayload)

    /** §5.1 X25519 predicate (identity keys and HPKE `enc`). */
    @JvmStatic public fun isAcceptableX25519(u: ByteArray): Boolean = X25519Policy.isAcceptable(u)

    /**
     * §5.1 Ed25519 point predicate for A (identity import) or R: canonical y < p, canonical sign
     * bit, decodable (a valid x exists, decided by the provider's decoder), not small-order.
     */
    @JvmStatic public fun isAcceptableEd25519Point(p: ByteArray): Boolean = Ed25519Policy.isAcceptablePoint(p)

    /** Rev 3 §8.2.1 key-independent signature checks: 64 bytes, S < L, R canonical and not small-order (not R decodability, SPEC-18). */
    @JvmStatic public fun isAcceptableEd25519SignatureEncoding(signature: ByteArray): Boolean =
        Ed25519Policy.isAcceptableSignatureEncoding(signature)

    /** §5.1 strict Ed25519 verification (prechecks + provider cofactorless equation). */
    @JvmStatic public fun verifyEd25519(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean =
        Crypto.ed25519Verify(publicKey, message, signature)

    /** Strictly decoded COSE_Sign1: the exact embedded payload bytes and the signature. */
    public class Sign1 internal constructor(payload: ByteArray, signature: ByteArray) {
        private val p = payload.copyOf(); private val s = signature.copyOf()
        public fun payload(): ByteArray = p.copyOf()
        public fun signature(): ByteArray = s.copyOf()
    }

    @JvmStatic @Throws(E2eeException::class)
    public fun decodeSign1(bytes: ByteArray, maxPayload: Int): Sign1 = codec { Wire.decodeCoseSign1(bytes, maxPayload).let { Sign1(it.payload, it.signature) } }

    /** A strictly decoded pairing artifact (structure + key checks + self-signature), not trusted. */
    public class Artifact internal constructor(
        public val kind: String,
        invitationId: ByteArray, invitationHash: ByteArray?, public val context: String,
        x25519: ByteArray, ed25519: ByteArray, public val signatureValid: Boolean,
    ) {
        private val iid = invitationId.copyOf(); private val ih = invitationHash?.copyOf()
        private val x = x25519.copyOf(); private val ed = ed25519.copyOf()
        public fun invitationId(): ByteArray = iid.copyOf()
        /** Response only: the bound invitation hash. */
        public fun invitationHash(): ByteArray? = ih?.copyOf()
        public fun x25519(): ByteArray = x.copyOf()
        public fun ed25519(): ByteArray = ed.copyOf()
        public fun identityId(): ByteArray = Wire.identityId(x, ed)
    }

    @JvmStatic @Throws(E2eeException::class)
    public fun decodeArtifact(bytes: ByteArray): Artifact = codec {
        if (bytes.size > Wire.MAX_ARTIFACT_BYTES) throw CodecException(us.voidpoint.arqs.e2ee.ErrorCategory.INVALID_ARTIFACT, "artifact too large")
        val c = Wire.decodeCoseSign1(bytes, Wire.MAX_ARTIFACT_BYTES)
        val p = Wire.decodePairingPayload(c.payload)
        val id = p.invitation?.identity ?: p.response!!.identity
        val ok = Crypto.ed25519Verify(id.ed, Wire.sigStructure(c.payload), c.signature)
        if (p.invitation != null) Artifact("invitation", p.invitation.invitationId, null, p.invitation.context, id.x, id.ed, ok)
        else Artifact("response", p.response!!.invitationId, p.response.invitationHash, p.response.context, id.x, id.ed, ok)
    }

    /** Strictly decoded envelope: recipient ID and the opaque enc||ct. */
    public class Envelope internal constructor(recipientIdentityId: ByteArray, encAndCt: ByteArray) {
        private val r = recipientIdentityId.copyOf(); private val e = encAndCt.copyOf()
        public fun recipientIdentityId(): ByteArray = r.copyOf()
        public fun encAndCt(): ByteArray = e.copyOf()
    }

    @JvmStatic @Throws(E2eeException::class)
    public fun decodeEnvelope(bytes: ByteArray, maxEncAndCt: Int): Envelope =
        codec { Wire.decodeEnvelope(bytes, maxEncAndCt).let { Envelope(it.recipientId, it.encAndCt) } }

    /** Strictly decoded inner message payload (the canonical §7 array), not authenticated. */
    public class Message internal constructor(
        public val context: String, relationshipId: ByteArray, senderIdentityId: ByteArray,
        recipientIdentityId: ByteArray, messageId: ByteArray, payload: ByteArray,
    ) {
        private val rel = relationshipId.copyOf(); private val s = senderIdentityId.copyOf()
        private val rc = recipientIdentityId.copyOf(); private val m = messageId.copyOf(); private val p = payload.copyOf()
        public fun relationshipId(): ByteArray = rel.copyOf()
        public fun senderIdentityId(): ByteArray = s.copyOf()
        public fun recipientIdentityId(): ByteArray = rc.copyOf()
        public fun messageId(): ByteArray = m.copyOf()
        public fun applicationPayload(): ByteArray = p.copyOf()
    }

    @JvmStatic @Throws(E2eeException::class)
    public fun decodeMessage(payloadBytes: ByteArray, maxPayload: Int): Message = codec {
        Wire.decodeMessagePayload(payloadBytes, maxPayload).let {
            Message(it.context, it.relationshipId, it.senderId, it.recipientId, it.messageId, it.payload)
        }
    }
}
