package us.voidpoint.arqs.e2ee

import us.voidpoint.arqs.e2ee.store.InvitationState
import us.voidpoint.arqs.e2ee.store.RelationshipState
import us.voidpoint.arqs.e2ee.store.Role
import us.voidpoint.arqs.e2ee.store.TerminalReason

/**
 * Result of a read-only strict inspection (structure, keys, context, self-signature). Inspection
 * never establishes trust or changes state. Instances are created only by [E2ee.inspect]; the
 * accept/complete operations re-validate the exact [artifactBytes] anyway.
 */
public sealed class InspectedArtifact(artifact: ByteArray, public val peerIdentity: PublicIdentity, public val context: ApplicationContext) {
    private val bytes = artifact.copyOf()
    public fun artifactBytes(): ByteArray = bytes.copyOf()
    @JvmSynthetic internal fun raw(): ByteArray = bytes
    /** Full peer fingerprint; the user must compare it via the authenticated external channel. */
    public val peerIdentityId: IdentityId get() = peerIdentity.identityId
}

/** An initiator's invitation as seen by a prospective responder. */
public class InspectedInvitation internal constructor(
    artifact: ByteArray,
    peerIdentity: PublicIdentity,
    context: ApplicationContext,
    public val invitationId: InvitationId,
    public val invitationHash: Digest32,
) : InspectedArtifact(artifact, peerIdentity, context) {
    override fun toString(): String = "InspectedInvitation(peer=" + peerIdentityId.toHex() + ")"
}

/** A responder's response as seen by the initiator. */
public class InspectedResponse internal constructor(
    artifact: ByteArray,
    peerIdentity: PublicIdentity,
    context: ApplicationContext,
    public val invitationId: InvitationId,
    public val invitationHash: Digest32,
) : InspectedArtifact(artifact, peerIdentity, context) {
    override fun toString(): String = "InspectedResponse(peer=" + peerIdentityId.toHex() + ")"
}

/**
 * Explicit user approval of a peer, modelling the externally authenticated comparison. It must name
 * the full peer identity ID, and — when an existing ACTIVE relationship is to be replaced — the exact
 * relationship ID being revoked (§6.4). If the state no longer matches, the operation is rejected.
 *
 * [replacing] may designate a relationship with a *different* peer identity (device replacement,
 * reinstall, identity loss; §6.4 "Explicit relationship replacement"). The library never infers a
 * replacement: the designation must come from an explicit application/user decision, never from
 * display names, routing addresses or other unauthenticated metadata. The new identity goes through
 * the full pairing checks; the designated relationship is revoked in the same transaction that
 * creates the new one, and stays ACTIVE if completion fails. No replay, deferral or trust state is
 * carried over; contact continuity and history association are application concerns.
 */
public class PairingApproval private constructor(
    public val approvedPeerIdentityId: IdentityId,
    public val replacesRelationshipId: RelationshipId?,
) {
    public companion object {
        @JvmStatic public fun of(approvedPeerIdentityId: IdentityId): PairingApproval = PairingApproval(approvedPeerIdentityId, null)
        @JvmStatic public fun replacing(approvedPeerIdentityId: IdentityId, oldRelationship: RelationshipId): PairingApproval =
            PairingApproval(approvedPeerIdentityId, oldRelationship)
    }
}

/** A newly created, durably recorded PENDING invitation. */
public class CreatedInvitation internal constructor(
    public val invitationId: InvitationId,
    artifact: ByteArray,
    public val expiresAtMillis: Long,
) {
    private val bytes = artifact.copyOf()
    public fun artifactBytes(): ByteArray = bytes.copyOf()
    public fun text(): String = ArtifactText.encode(bytes)
}

/** Result of the responder accepting an invitation; [retried] = exact stored response re-served. */
public class AcceptedInvitation internal constructor(
    public val relationshipId: RelationshipId,
    public val peerIdentityId: IdentityId,
    response: ByteArray,
    public val retried: Boolean,
) {
    private val bytes = response.copyOf()
    public fun responseBytes(): ByteArray = bytes.copyOf()
    public fun responseText(): String = ArtifactText.encode(bytes)
}

/** Result of the initiator completing pairing; [idempotent] = already consumed by this response. */
public class CompletedPairing internal constructor(
    public val relationshipId: RelationshipId,
    public val peerIdentityId: IdentityId,
    public val idempotent: Boolean,
)

public class InvitationInfo internal constructor(
    public val invitationId: InvitationId,
    public val state: InvitationState,
    public val terminalReason: TerminalReason,
    public val createdAtMillis: Long,
    public val expiresAtMillis: Long,
    public val relationshipId: RelationshipId?,
)

/** Enumerated trust state; ACTIVE is local authorization, not confirmed bilateral communication. */
public class RelationshipInfo internal constructor(
    public val relationshipId: RelationshipId,
    public val peerIdentity: PublicIdentity,
    public val context: ApplicationContext,
    public val profile: String,
    public val role: Role,
    public val state: RelationshipState,
    public val createdAtMillis: Long,
) {
    public val peerIdentityId: IdentityId get() = peerIdentity.identityId
    override fun toString(): String = "RelationshipInfo(" + relationshipId.toHex() + ", " + state + ")"
}
