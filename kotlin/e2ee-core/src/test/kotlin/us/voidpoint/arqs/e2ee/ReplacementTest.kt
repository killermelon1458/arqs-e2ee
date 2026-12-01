package us.voidpoint.arqs.e2ee

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import us.voidpoint.arqs.e2ee.internal.Wire
import us.voidpoint.arqs.e2ee.internal.X25519Policy
import us.voidpoint.arqs.e2ee.store.RelationshipState
import us.voidpoint.arqs.e2ee.testing.FaultInjectingSecurityStore
import us.voidpoint.arqs.e2ee.testing.InMemorySecurityStore
import us.voidpoint.arqs.e2ee.testing.TestInbox

/**
 * K-07 (Draft Revision 4, §6.4 "Explicit relationship replacement"): an application may explicitly
 * name an existing ACTIVE relationship to be replaced by a newly paired, different peer identity
 * (device replacement, reinstall, identity loss). Replacement is never inferred, the new identity goes
 * through the complete pairing procedure, the old relationship is revoked atomically with the new one's
 * creation, failure leaves the old one ACTIVE, and no security state is transferred.
 */
class ReplacementTest {

    private fun states(p: Party) = p.e.relationships().associate { it.relationshipId to it.state }

    private fun inviteFrom(a: Party, b: Party): InspectedInvitation = b.e.inspect(a.e.createInvitation().text()) as InspectedInvitation

    private fun respond(a: Party, b: Party): InspectedResponse {
        val ii = inviteFrom(a, b)
        val acc = b.e.acceptInvitation(ii, PairingApproval.of(ii.peerIdentityId))
        return a.e.inspect(acc.responseText()) as InspectedResponse
    }

    private fun sendAndAccept(from: Party, to: Party, rel: RelationshipId, inbox: TestInbox = TestInbox()): ByteArray {
        val env = from.e.seal(rel, "hi".toByteArray()).envelopeBytes()
        val r = to.e.open(env)
        assertEquals(OpenResult.Status.VERIFIED, r.status, r.toString())
        assertEquals(ReceiveOutcome.ACCEPTED, to.e.acceptVerified(r.verifiedMessage!!, inbox).outcome)
        return env
    }

    /** Initiator side: A replaces its relationship with B by one with B2 (B reinstalled, new keys). */
    @Test
    fun initiatorReplacesWithDifferentIdentity() {
        val a = Party(); val b = Party(); val b2 = Party()
        val old = pair(a, b).relationshipId
        val oldEnv = sendAndAccept(b, a, old)
        val ir = respond(a, b2)
        val done = a.e.completePairing(ir, PairingApproval.replacing(b2.id, old))
        assertNotEquals(old, done.relationshipId)
        assertEquals(mapOf(old to RelationshipState.REVOKED, done.relationshipId to RelationshipState.ACTIVE), states(a))
        // terminal tombstone: old relationship neither seals nor accepts, including replays of its traffic
        expectError(ErrorCategory.PEER_REVOKED) { a.e.seal(old, ByteArray(1)) }
        assertEquals(OpenResult.Status.PERMANENT_REJECT, a.e.open(oldEnv).status)
        assertEquals(OpenResult.Status.PERMANENT_REJECT, a.e.open(b.e.seal(old, ByteArray(1)).envelopeBytes()).status)
        // the new relationship starts with fresh state and works in both directions
        sendAndAccept(b2, a, done.relationshipId)
        sendAndAccept(a, b2, done.relationshipId)
        // retrying the completion is idempotent and does not revive or re-revoke anything
        assertTrue(a.e.completePairing(ir, PairingApproval.replacing(b2.id, old)).idempotent)
        assertEquals(RelationshipState.REVOKED, states(a)[old])
    }

    /** Responder side: B2 (A's new installation) invites; B replaces its relationship with A. */
    @Test
    fun responderReplacesWithDifferentIdentity() {
        val a = Party(); val b = Party(); val a2 = Party()
        val old = pair(a, b).relationshipId
        val ii = inviteFrom(a2, b)
        val acc = b.e.acceptInvitation(ii, PairingApproval.replacing(a2.id, old))
        assertEquals(mapOf(old to RelationshipState.REVOKED, acc.relationshipId to RelationshipState.ACTIVE), states(b))
        val ir = a2.e.inspect(acc.responseText()) as InspectedResponse
        a2.e.completePairing(ir, PairingApproval.of(b.id))
        sendAndAccept(a2, b, acc.relationshipId)
        // the old relationship's invitation cannot be answered again (responder record revoked)
        assertEquals(OpenResult.Status.PERMANENT_REJECT, b.e.open(a.e.seal(old, ByteArray(1)).envelopeBytes()).status)
    }

    /** Without explicit designation nothing is replaced: a different identity is simply an additional peer. */
    @Test
    fun replacementIsNeverInferred() {
        val a = Party(); val b = Party(); val b2 = Party()
        val old = pair(a, b).relationshipId
        val ir = respond(a, b2)
        val done = a.e.completePairing(ir, PairingApproval.of(b2.id))
        assertEquals(mapOf(old to RelationshipState.ACTIVE, done.relationshipId to RelationshipState.ACTIVE), states(a))
    }

    /** Designation must name an ACTIVE relationship; a stale, unknown or revoked one is rejected and nothing changes. */
    @Test
    fun designationMustNameActiveRelationship() {
        val a = Party(); val b = Party(); val c = Party(); val b2 = Party()
        val old = pair(a, b).relationshipId
        val other = pair(a, c).relationshipId
        val ir = respond(a, b2)
        expectError(ErrorCategory.STATE_CHANGED) { a.e.completePairing(ir, PairingApproval.replacing(b2.id, RelationshipId(ByteArray(32)))) }
        assertTrue(a.e.revokeRelationship(other))
        expectError(ErrorCategory.STATE_CHANGED) { a.e.completePairing(ir, PairingApproval.replacing(b2.id, other)) }
        assertEquals(mapOf(old to RelationshipState.ACTIVE, other to RelationshipState.REVOKED), states(a))
        // two applications racing to replace the same old relationship: the second approval is stale
        val ir2 = respond(a, Party())
        a.e.completePairing(ir, PairingApproval.replacing(b2.id, old))
        expectError(ErrorCategory.STATE_CHANGED) { a.e.completePairing(ir2, PairingApproval.replacing(ir2.peerIdentityId, old)) }
        assertEquals(1, a.e.relationships().count { it.state == RelationshipState.ACTIVE })
    }

    /** Storage failure at local completion (initiator and responder) leaves the old relationship ACTIVE. */
    @Test
    fun failedCompletionDoesNotRevoke() {
        val fa = FaultInjectingSecurityStore(InMemorySecurityStore())
        val fb = FaultInjectingSecurityStore(InMemorySecurityStore())
        val a = Party(store = fa); val b = Party(store = fb)
        val old = pair(a, b).relationshipId
        // initiator
        val ir = respond(a, Party())
        fa.failBeforeCommit.set(1)
        expectError(ErrorCategory.STORAGE_FAILURE) { a.e.completePairing(ir, PairingApproval.replacing(ir.peerIdentityId, old)) }
        assertEquals(mapOf(old to RelationshipState.ACTIVE), states(a))
        fa.failOperation = "writeInvitation"
        expectError(ErrorCategory.STORAGE_FAILURE) { a.e.completePairing(ir, PairingApproval.replacing(ir.peerIdentityId, old)) }
        fa.failOperation = null
        assertEquals(mapOf(old to RelationshipState.ACTIVE), states(a))
        sendAndAccept(b, a, old)
        // responder
        val ii = inviteFrom(Party(), b)
        fb.failBeforeCommit.set(1)
        expectError(ErrorCategory.STORAGE_FAILURE) { b.e.acceptInvitation(ii, PairingApproval.replacing(ii.peerIdentityId, old)) }
        assertEquals(mapOf(old to RelationshipState.ACTIVE), states(b))
        sendAndAccept(a, b, old)
    }

    /** Protocol failure at completion (expiry, key reuse) also leaves the old relationship ACTIVE. */
    @Test
    fun rejectedCompletionDoesNotRevoke() {
        val a = Party(); val b = Party()
        val old = pair(a, b).relationshipId
        // expired invitation
        val ir = respond(a, Party())
        a.clock.advance(a.e.listInvitations().last().expiresAtMillis - a.clock.wall + 1)
        expectError(ErrorCategory.PAIRING_EXPIRED) { a.e.completePairing(ir, PairingApproval.replacing(ir.peerIdentityId, old)) }
        assertEquals(mapOf(old to RelationshipState.ACTIVE), states(a))
        // replacement identity reusing the old peer's signing key or (still ACTIVE) encryption key
        for (squat in listOf(
            replacementResponse(a, x = Party().e.publicIdentity.x25519PublicKey(), signer = b),
            replacementResponse(a, x = b.e.publicIdentity.x25519PublicKey(), signer = Party()),
        )) {
            expectError(ErrorCategory.KEY_REUSE) { a.e.completePairing(squat, PairingApproval.replacing(squat.peerIdentityId, old)) }
            assertEquals(mapOf(old to RelationshipState.ACTIVE), states(a))
        }
    }

    /** After replacement, the old peer's encryption key no longer blocks; its signing key stays reserved. */
    @Test
    fun replacedPeerKeysAfterReplacement() {
        val a = Party(); val b = Party(); val b2 = Party()
        val old = pair(a, b).relationshipId
        a.e.completePairing(respond(a, b2), PairingApproval.replacing(b2.id, old))
        val reusesX = replacementResponse(a, x = b.e.publicIdentity.x25519PublicKey(), signer = Party())
        a.e.completePairing(reusesX, PairingApproval.of(reusesX.peerIdentityId))
        val reusesEd = replacementResponse(a, x = Party().e.publicIdentity.x25519PublicKey(), signer = b)
        expectError(ErrorCategory.KEY_REUSE) { a.e.completePairing(reusesEd, PairingApproval.of(reusesEd.peerIdentityId)) }
    }

    /** Legitimate same-identity re-pairing still works: replacing in place, and after revocation. */
    @Test
    fun sameIdentityRepairingUnaffectedByCrossTypeChecks() {
        val a = Party()
        var b = Party()
        while (!X25519Policy.isAcceptable(b.e.publicIdentity.ed25519PublicKey())) b = Party()
        val first = pair(a, b).relationshipId
        val ii = inviteFrom(a, b)
        val acc = b.e.acceptInvitation(ii, PairingApproval.replacing(a.id, first))
        val second = a.e.completePairing(a.e.inspect(acc.responseText()) as InspectedResponse, PairingApproval.replacing(b.id, first)).relationshipId
        assertTrue(a.e.revokeRelationship(second)); assertTrue(b.e.revokeRelationship(second))
        val third = pair(a, b).relationshipId
        assertEquals(RelationshipState.ACTIVE, states(a)[third])
        assertEquals(3, a.e.relationships().size)
    }

    /** A response from [signer]'s signing key carrying encryption key [x] (valid self-signature). */
    private fun replacementResponse(a: Party, x: ByteArray, signer: Party): InspectedResponse {
        val ii = inviteFrom(a, signer)
        val payload = Wire.encodeResponsePayload(ii.invitationId.toByteArray(), ii.invitationHash.toByteArray(), CTX, x,
            signer.e.publicIdentity.ed25519PublicKey())
        return a.e.inspectBytes(signer.signInner(payload)) as InspectedResponse
    }
}
