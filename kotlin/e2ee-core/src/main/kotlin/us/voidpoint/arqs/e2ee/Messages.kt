package us.voidpoint.arqs.e2ee

import us.voidpoint.arqs.e2ee.store.StoreTransaction

/** Normative receiver outcome classes (PROTOCOL_V1.md §8.2). */
public enum class ReceiveOutcome { ACCEPTED, DUPLICATE, PERMANENT_REJECT, PAIRING_DEFERRED, TRANSIENT, IDENTITY_UNAVAILABLE }

/** An encrypted envelope ready for any transport; retain it with [messageId] for exact retries. */
public class SealedMessage internal constructor(
    public val relationshipId: RelationshipId,
    public val messageId: MessageId,
    envelope: ByteArray,
) {
    private val bytes = envelope.copyOf()
    /** Complete `wire_bytes` (§8). */
    public fun envelopeBytes(): ByteArray = bytes.copyOf()
    override fun toString(): String = "SealedMessage(" + messageId.toHex() + ", " + bytes.size + " bytes)"
}

/** Replay key (local identity implicit): (relationship ID, sender identity ID, message ID). */
public class ReplayKey internal constructor(
    public val relationshipId: RelationshipId,
    public val senderIdentityId: IdentityId,
    public val messageId: MessageId,
)

/**
 * An authenticated, immutable message returned by [E2ee.open]. It is *not* accepted yet: pass it to
 * [E2ee.acceptVerified]. It has no public constructor, and [E2ee.acceptVerified] only accepts the
 * exact instances issued by the same engine instance (identity-tracked), so look-alike objects are
 * rejected. toString() never prints the payload.
 */
public class VerifiedMessage private constructor(
    public val relationshipId: RelationshipId,
    public val senderIdentityId: IdentityId,
    public val recipientIdentityId: IdentityId,
    public val messageId: MessageId,
    public val context: ApplicationContext,
    /** H(canonical inner message bytes) — the replay digest. */
    public val contentDigest: Digest32,
    payload: ByteArray,
) {
    private val data: ByteArray = payload.copyOf()

    /** Defensive copy of the opaque application payload. */
    public fun payload(): ByteArray = data.copyOf()
    public fun payloadSize(): Int = data.size
    public val replayKey: ReplayKey get() = ReplayKey(relationshipId, senderIdentityId, messageId)

    override fun toString(): String = "VerifiedMessage(" + messageId.toHex() + ", " + data.size + " bytes)"

    // Factories are @JvmSynthetic: Kotlin `internal` is public in bytecode, so without it Java code
    // could call VerifiedMessage.Companion.create(...) / OpenResult.Companion.deferred(...) (KR-R3/R6).
    internal companion object {
        @JvmSynthetic
        fun create(
            relationshipId: RelationshipId, senderIdentityId: IdentityId, recipientIdentityId: IdentityId,
            messageId: MessageId, context: ApplicationContext, contentDigest: Digest32, payload: ByteArray,
        ) = VerifiedMessage(relationshipId, senderIdentityId, recipientIdentityId, messageId, context, contentDigest, payload)
    }
}

/** Result of [E2ee.open]: an authenticated message, a deferral, or a classified failure. */
public class OpenResult private constructor(
    public val status: Status,
    public val category: ErrorCategory?,
    public val verifiedMessage: VerifiedMessage?,
    eligibleInvitations: List<InvitationId>,
) {
    public enum class Status { VERIFIED, PAIRING_DEFERRED, PERMANENT_REJECT, TRANSIENT, IDENTITY_UNAVAILABLE }

    /** For PAIRING_DEFERRED: the PENDING, unexpired invitations eligible at this receipt. */
    public val eligibleInvitations: List<InvitationId> = eligibleInvitations.toList()

    /** Receive outcome for non-VERIFIED results (VERIFIED becomes an outcome only after acceptance). */
    public val outcome: ReceiveOutcome?
        get() = when (status) {
            Status.VERIFIED -> null
            Status.PAIRING_DEFERRED -> ReceiveOutcome.PAIRING_DEFERRED
            Status.PERMANENT_REJECT -> ReceiveOutcome.PERMANENT_REJECT
            Status.TRANSIENT -> ReceiveOutcome.TRANSIENT
            Status.IDENTITY_UNAVAILABLE -> ReceiveOutcome.IDENTITY_UNAVAILABLE
        }

    override fun toString(): String = "OpenResult($status, $category)"

    internal companion object {
        @JvmSynthetic fun verified(m: VerifiedMessage) = OpenResult(Status.VERIFIED, null, m, emptyList())
        @JvmSynthetic fun deferred(ids: List<InvitationId>) = OpenResult(Status.PAIRING_DEFERRED, ErrorCategory.UNKNOWN_PEER, null, ids)
        @JvmSynthetic fun reject(c: ErrorCategory) = OpenResult(Status.PERMANENT_REJECT, c, null, emptyList())
        @JvmSynthetic fun transient(c: ErrorCategory) = OpenResult(Status.TRANSIENT, c, null, emptyList())
        @JvmSynthetic fun identityUnavailable() = OpenResult(Status.IDENTITY_UNAVAILABLE, ErrorCategory.IDENTITY_UNAVAILABLE, null, emptyList())
    }
}

/**
 * Application write performed inside the acceptance transaction (§9): persist the payload to the
 * application inbox or apply the atomic business-state update. Throwing rolls back the whole
 * transaction, including the replay insertion. Do not perform non-transactional external effects here;
 * queue them in a durable inbox instead.
 *
 * [tx] is the engine's own security-store transaction, passed unnarrowed so the application can
 * reach its store-specific handle (e.g. downcast to its SQL transaction type) and write its own
 * tables atomically. The handler MUST NOT read or write security records through it (identity,
 * clock, invitations, responders, relationships, replays, deferrals, versions): doing so bypasses
 * every protocol check. A narrowed view was not introduced because it would break those downcasts
 * (review info item; findings K-25).
 */
public fun interface AcceptanceHandler {
    @Throws(Exception::class)
    public fun onNewMessage(tx: StoreTransaction, message: VerifiedMessage)
}

/** Durable acceptance result. Only ACCEPTED/DUPLICATE permit releasing transport custody. */
public class AcceptanceResult internal constructor(
    public val outcome: ReceiveOutcome,
    public val category: ErrorCategory?,
    /** Cause of a TRANSIENT failure (storage or application handler); never shown to peers. */
    public val failureCause: Throwable?,
) {
    override fun toString(): String = "AcceptanceResult($outcome, $category)"
}
