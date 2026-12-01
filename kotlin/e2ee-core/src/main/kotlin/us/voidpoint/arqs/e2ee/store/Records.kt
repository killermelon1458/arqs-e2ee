package us.voidpoint.arqs.e2ee.store

/*
 * Persisted security-state records (PROTOCOL_V1.md §11.1). These are SPI value types exchanged
 * with a [SecurityStore] implementation; their storage schema is implementation-specific. All byte
 * arrays are defensively copied on construction and on access. toString() never prints contents.
 */

private fun ByteArray?.cp(): ByteArray? = this?.copyOf()

/** The local identity: public keys, immutable context and *protected* private-key blob. */
public class IdentityRecord(
    public val context: String,
    x25519Public: ByteArray,
    ed25519Public: ByteArray,
    protectedPrivateKeys: ByteArray,
    public val createdAtMillis: Long,
) {
    private val x = x25519Public.copyOf()
    private val ed = ed25519Public.copyOf()
    private val sk = protectedPrivateKeys.copyOf()
    public val x25519Public: ByteArray get() = x.copyOf()
    public val ed25519Public: ByteArray get() = ed.copyOf()
    /** Output of [KeyProtector.wrap]; opaque to the store. */
    public val protectedPrivateKeys: ByteArray get() = sk.copyOf()
    override fun toString(): String = "IdentityRecord(<redacted>)"
}

/** Persistent wall-clock high-water mark for invitation operations (§6.1). */
public class ClockRecord(
    public val highWaterMillis: Long,
    public val epoch: Long,
    /** Set when rollback/unreliability was observed; cleared only by explicit acknowledgment. */
    public val awaitingAcknowledgment: Boolean,
)

public enum class InvitationState { PENDING, CONSUMED, CANCELLED, EXPIRED }

public enum class TerminalReason { NONE, USER_CANCELLED, CLOCK_FAILURE, EXPIRED_WALL_CLOCK, EXPIRED_MONOTONIC }

/** Initiator-side invitation record keyed by invitation ID (§6.4). */
public class InvitationRecord(
    invitationId: ByteArray,
    public val context: String,
    artifactBytes: ByteArray,
    public val createdAtMillis: Long,
    public val expiresAtMillis: Long,
    public val lifetimeMillis: Long,
    /** Monotonic time domain (e.g. boot ID) at creation, or null if unavailable. */
    public val monotonicDomain: String?,
    public val monotonicCreatedNanos: Long,
    public val state: InvitationState,
    public val terminalReason: TerminalReason,
    acceptedResponseBytes: ByteArray?,
    relationshipId: ByteArray?,
) {
    private val id = invitationId.copyOf()
    private val art = artifactBytes.copyOf()
    private val resp = acceptedResponseBytes.cp()
    private val rel = relationshipId.cp()
    public val invitationId: ByteArray get() = id.copyOf()
    public val artifactBytes: ByteArray get() = art.copyOf()
    public val acceptedResponseBytes: ByteArray? get() = resp.cp()
    public val relationshipId: ByteArray? get() = rel.cp()

    public fun withState(state: InvitationState, reason: TerminalReason): InvitationRecord =
        InvitationRecord(id, context, art, createdAtMillis, expiresAtMillis, lifetimeMillis, monotonicDomain,
            monotonicCreatedNanos, state, reason, resp, rel)

    public fun consumed(responseBytes: ByteArray, relationshipId: ByteArray): InvitationRecord =
        InvitationRecord(id, context, art, createdAtMillis, expiresAtMillis, lifetimeMillis, monotonicDomain,
            monotonicCreatedNanos, InvitationState.CONSUMED, TerminalReason.NONE, responseBytes, relationshipId)

    override fun toString(): String = "InvitationRecord(state=$state)"
}

public enum class ResponderState { RESPONDED, REVOKED }

/**
 * Responder-side record keyed by invitation hash, with unique collision index
 * (initiatorIdentityId, context, invitationId) (§6.4).
 */
public class ResponderRecord(
    invitationHash: ByteArray,
    initiatorIdentityId: ByteArray,
    public val context: String,
    invitationId: ByteArray,
    invitationBytes: ByteArray,
    responseBytes: ByteArray,
    relationshipId: ByteArray,
    public val state: ResponderState,
) {
    private val h = invitationHash.copyOf()
    private val ini = initiatorIdentityId.copyOf()
    private val iid = invitationId.copyOf()
    private val inv = invitationBytes.copyOf()
    private val resp = responseBytes.copyOf()
    private val rel = relationshipId.copyOf()
    public val invitationHash: ByteArray get() = h.copyOf()
    public val initiatorIdentityId: ByteArray get() = ini.copyOf()
    public val invitationId: ByteArray get() = iid.copyOf()
    public val invitationBytes: ByteArray get() = inv.copyOf()
    public val responseBytes: ByteArray get() = resp.copyOf()
    public val relationshipId: ByteArray get() = rel.copyOf()

    public fun withState(state: ResponderState): ResponderRecord =
        ResponderRecord(h, ini, context, iid, inv, resp, rel, state)

    override fun toString(): String = "ResponderRecord(state=$state)"
}

public enum class RelationshipState { ACTIVE, REVOKED }

public enum class Role { INITIATOR, RESPONDER }

/** Relationship / trust record including pinned peer keys; REVOKED is a terminal tombstone. */
public class RelationshipRecord(
    relationshipId: ByteArray,
    peerIdentityId: ByteArray,
    peerX25519Public: ByteArray,
    peerEd25519Public: ByteArray,
    public val context: String,
    public val profile: String,
    public val role: Role,
    public val state: RelationshipState,
    public val createdAtMillis: Long,
    public val revokedAtMillis: Long,
) {
    private val rid = relationshipId.copyOf()
    private val pid = peerIdentityId.copyOf()
    private val px = peerX25519Public.copyOf()
    private val ped = peerEd25519Public.copyOf()
    public val relationshipId: ByteArray get() = rid.copyOf()
    public val peerIdentityId: ByteArray get() = pid.copyOf()
    public val peerX25519Public: ByteArray get() = px.copyOf()
    public val peerEd25519Public: ByteArray get() = ped.copyOf()

    public fun revoked(atMillis: Long): RelationshipRecord =
        RelationshipRecord(rid, pid, px, ped, context, profile, role, RelationshipState.REVOKED, createdAtMillis, atMillis)

    override fun toString(): String = "RelationshipRecord(state=$state, role=$role)"
}

/**
 * Durable acceptance record. Unique key: (relationshipId, senderIdentityId, messageId); the local
 * identity component is implicit because a store is dedicated to one local identity (§9).
 */
public class ReplayRecord(
    relationshipId: ByteArray,
    senderIdentityId: ByteArray,
    messageId: ByteArray,
    contentDigest: ByteArray,
) {
    private val rid = relationshipId.copyOf()
    private val sid = senderIdentityId.copyOf()
    private val mid = messageId.copyOf()
    private val dig = contentDigest.copyOf()
    public val relationshipId: ByteArray get() = rid.copyOf()
    public val senderIdentityId: ByteArray get() = sid.copyOf()
    public val messageId: ByteArray get() = mid.copyOf()
    public val contentDigest: ByteArray get() = dig.copyOf()
    override fun toString(): String = "ReplayRecord"
}

/**
 * Deferred-envelope custody entry or terminal marker (§8.2). Keyed by SHA-256 of the exact
 * ciphertext; [ciphertext] is retained for collision-safe comparison while not terminal.
 *
 * [monotonicDomain]/[monotonicReceiptNanos] are the monotonic anchor sampled at first receipt
 * (§8.2 rule 7, Draft Revision 5); a null domain means no anchor (none was available, or the record
 * predates schema support). Like [firstReceiptMillis] and [deadlineMillis], the anchor is written
 * once and never updated.
 */
public class DeferralRecord @JvmOverloads constructor(
    digest: ByteArray,
    ciphertext: ByteArray?,
    public val sizeBytes: Long,
    public val firstReceiptMillis: Long,
    public val deadlineMillis: Long,
    eligibleInvitationIds: List<ByteArray>,
    public val terminal: Boolean,
    public val monotonicDomain: String? = null,
    public val monotonicReceiptNanos: Long = 0,
) {
    private val dg = digest.copyOf()
    private val ct = ciphertext.cp()
    private val elig = eligibleInvitationIds.map { it.copyOf() }
    public val digest: ByteArray get() = dg.copyOf()
    public val ciphertext: ByteArray? get() = ct.cp()
    public val eligibleInvitationIds: List<ByteArray> get() = elig.map { it.copyOf() }

    public fun asTerminalMarker(): DeferralRecord =
        DeferralRecord(dg, null, 0, firstReceiptMillis, deadlineMillis, elig, true, monotonicDomain, monotonicReceiptNanos)

    override fun toString(): String = "DeferralRecord(terminal=$terminal)"
}
