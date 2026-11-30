package us.voidpoint.arqs.e2ee

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import us.voidpoint.arqs.e2ee.internal.Wire
import us.voidpoint.arqs.e2ee.store.InvitationState
import us.voidpoint.arqs.e2ee.store.RelationshipState
import us.voidpoint.arqs.e2ee.store.Role
import us.voidpoint.arqs.e2ee.store.TerminalReason
import us.voidpoint.arqs.e2ee.testing.InMemorySecurityStore
import us.voidpoint.arqs.e2ee.testing.TestClock

class PairingTest {

    private fun approve(i: InspectedArtifact) = PairingApproval.of(i.peerIdentityId)

    @Test
    fun offlineExchangeProducesSameRelationshipOnBothSides() {
        val a = Party(); val b = Party()
        val inv = a.e.createInvitation()
        val ii = b.e.inspect(inv.text()) as InspectedInvitation
        assertEquals(a.id, ii.peerIdentityId)
        assertEquals(inv.invitationId, ii.invitationId)
        assertArrayEquals(Wire.sha256(inv.artifactBytes()), ii.invitationHash.toByteArray())
        val acc = b.e.acceptInvitation(ii, approve(ii))
        assertFalse(acc.retried)
        val ir = a.e.inspect(acc.responseText()) as InspectedResponse
        assertEquals(b.id, ir.peerIdentityId)
        val done = a.e.completePairing(ir, approve(ir))
        assertEquals(acc.relationshipId, done.relationshipId)
        val expected = Wire.relationshipId(Wire.sha256(inv.artifactBytes()), Wire.sha256(acc.responseBytes()))
        assertArrayEquals(expected, done.relationshipId.toByteArray())
        val ra = a.e.relationships().single(); val rb = b.e.relationships().single()
        assertEquals(Role.INITIATOR, ra.role); assertEquals(Role.RESPONDER, rb.role)
        assertEquals(RelationshipState.ACTIVE, ra.state); assertEquals(b.id, ra.peerIdentityId)
        assertEquals(InvitationState.CONSUMED, a.e.listInvitations().single().state)
    }

    @Test
    fun inspectionIsReadOnlyAndApprovalMustNameFullFingerprint() {
        val a = Party(); val b = Party()
        val inv = a.e.createInvitation()
        val snapBefore = (b.store as InMemorySecurityStore).snapshot()
        repeat(3) { b.e.inspect(inv.text()) }
        assertEquals(0, b.e.relationships().size)
        assertEquals(snapBefore.replayCount(), (b.store as InMemorySecurityStore).snapshot().replayCount())
        val ii = b.e.inspect(inv.text()) as InspectedInvitation
        expectError(ErrorCategory.APPROVAL_MISMATCH) { b.e.acceptInvitation(ii, PairingApproval.of(b.id)) }
        assertEquals(0, b.e.relationships().size)
    }

    @Test
    fun contextMismatchAndTamperedArtifactRejected() {
        val a = Party(); val other = Party(ctx = "com.example.other")
        val inv = a.e.createInvitation()
        expectError(ErrorCategory.CONTEXT_MISMATCH) { other.e.inspect(inv.text()) }
        val bytes = inv.artifactBytes()
        bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte()
        expectError(ErrorCategory.INVALID_SIGNATURE) { Party().e.inspectBytes(bytes) }
    }

    @Test
    fun selfPairingRejected() {
        val a = Party()
        val inv = a.e.createInvitation()
        val ii = a.e.inspect(inv.text()) as InspectedInvitation
        expectError(ErrorCategory.SELF_PAIRING) { a.e.acceptInvitation(ii, approve(ii)) }
    }

    @Test
    fun exactRetriesAreIdempotentIncludingAfterRestart() {
        val a = Party(); val b = Party()
        val inv = a.e.createInvitation()
        val ii = b.e.inspect(inv.text()) as InspectedInvitation
        val acc1 = b.e.acceptInvitation(ii, approve(ii))
        b.reload()
        val acc2 = b.e.acceptInvitation(b.e.inspect(inv.text()) as InspectedInvitation, approve(ii))
        assertTrue(acc2.retried)
        assertArrayEquals(acc1.responseBytes(), acc2.responseBytes())
        val ir = a.e.inspect(acc1.responseText()) as InspectedResponse
        val d1 = a.e.completePairing(ir, approve(ir))
        a.reload()
        val d2 = a.e.completePairing(a.e.inspect(acc2.responseText()) as InspectedResponse, approve(ir))
        assertTrue(d2.idempotent); assertEquals(d1.relationshipId, d2.relationshipId)
        assertEquals(1, a.e.relationships().size)
    }

    @Test
    fun declinedResponseLeavesInvitationPendingAndAnotherResponseMayComplete() {
        val a = Party(); val b = Party(); val c = Party()
        val inv = a.e.createInvitation()
        val rb = b.e.acceptInvitation(b.e.inspect(inv.text()) as InspectedInvitation, PairingApproval.of(a.id))
        val rc = c.e.acceptInvitation(c.e.inspect(inv.text()) as InspectedInvitation, PairingApproval.of(a.id))
        // A inspects B's response and declines (does nothing): still PENDING
        a.e.inspect(rb.responseText())
        assertEquals(InvitationState.PENDING, a.e.listInvitations().single().state)
        // A completes with C (the authenticated return channel delivered C)
        val ic = a.e.inspect(rc.responseText()) as InspectedResponse
        a.e.completePairing(ic, approve(ic))
        // B's (conflicting) response is now rejected: invitation consumed by a different response
        val ib = a.e.inspect(rb.responseText()) as InspectedResponse
        expectError(ErrorCategory.PAIRING_ALREADY_USED) { a.e.completePairing(ib, approve(ib)) }
        assertEquals(1, a.e.relationships().size)
    }

    @Test
    fun wrongTranscriptAndUnknownInvitationRejected() {
        val a = Party(); val b = Party()
        val inv1 = a.e.createInvitation(); val inv2 = a.e.createInvitation()
        val other = Party()
        val invOther = other.e.createInvitation()
        val r = b.e.acceptInvitation(b.e.inspect(invOther.text()) as InspectedInvitation, PairingApproval.of(other.id))
        val ir = a.e.inspect(r.responseText()) as InspectedResponse
        expectError(ErrorCategory.UNKNOWN_INVITATION) { a.e.completePairing(ir, approve(ir)) }
        assertEquals(2, a.e.listInvitations().count { it.state == InvitationState.PENDING })
        assertNotEquals(inv1.invitationId, inv2.invitationId)
    }

    @Test
    fun expiredAndCancelledInvitationsCannotComplete() {
        val clock = TestClock()
        val a = Party(clock); val b = Party()
        val inv = a.e.createInvitation(60_000)
        val resp = b.e.acceptInvitation(b.e.inspect(inv.text()) as InspectedInvitation, PairingApproval.of(a.id))
        clock.advance(60_000) // now == expiration -> forbidden
        val ir = a.e.inspect(resp.responseText()) as InspectedResponse
        expectError(ErrorCategory.PAIRING_EXPIRED) { a.e.completePairing(ir, approve(ir)) }
        val info = a.e.listInvitations().single()
        assertEquals(InvitationState.EXPIRED, info.state)
        assertEquals(TerminalReason.EXPIRED_WALL_CLOCK, info.terminalReason)
        expectError(ErrorCategory.PAIRING_EXPIRED) { a.e.completePairing(ir, approve(ir)) } // terminal: no reopen

        val inv2 = a.e.createInvitation()
        a.e.cancelInvitation(inv2.invitationId)
        val c = Party()
        val resp2 = c.e.acceptInvitation(c.e.inspect(inv2.text()) as InspectedInvitation, PairingApproval.of(a.id))
        val ir2 = a.e.inspect(resp2.responseText()) as InspectedResponse
        expectError(ErrorCategory.PAIRING_CANCELLED) { a.e.completePairing(ir2, approve(ir2)) }
    }

    @Test
    fun monotonicEvidenceExpiresEvenIfWallClockIsHeldBack() {
        val clock = TestClock()
        val a = Party(clock); val b = Party()
        val inv = a.e.createInvitation(60_000)
        val resp = b.e.acceptInvitation(b.e.inspect(inv.text()) as InspectedInvitation, PairingApproval.of(a.id))
        clock.monoNanos += 61_000L * 1_000_000 // wall unchanged, monotonic advanced
        val ir = a.e.inspect(resp.responseText()) as InspectedResponse
        expectError(ErrorCategory.PAIRING_EXPIRED) { a.e.completePairing(ir, approve(ir)) }
        assertEquals(TerminalReason.EXPIRED_MONOTONIC, a.e.listInvitations().single().terminalReason)
        // a different monotonic domain (reboot) is never compared: wall clock alone decides
        val c = Party()
        val inv2 = a.e.createInvitation(60_000)
        clock.domain = "test-boot-2"; clock.monoNanos = 0
        val resp2 = c.e.acceptInvitation(c.e.inspect(inv2.text()) as InspectedInvitation, PairingApproval.of(a.id))
        val ir2 = a.e.inspect(resp2.responseText()) as InspectedResponse
        a.e.completePairing(ir2, approve(ir2))
    }

    @Test
    fun clockRollbackBeforeObservedExpiryCancelsPendingAndRequiresAcknowledgment() {
        val clock = TestClock()
        val a = Party(clock); val b = Party()
        val inv = a.e.createInvitation(3_600_000)
        val resp = b.e.acceptInvitation(b.e.inspect(inv.text()) as InspectedInvitation, PairingApproval.of(a.id))
        clock.wall -= 10_000 // rollback below high-water mark, before expiry was observed
        val ir = a.e.inspect(resp.responseText()) as InspectedResponse
        expectError(ErrorCategory.CLOCK_UNRELIABLE) { a.e.completePairing(ir, approve(ir)) }
        val info = a.e.listInvitations().single()
        assertEquals(InvitationState.CANCELLED, info.state)
        assertEquals(TerminalReason.CLOCK_FAILURE, info.terminalReason)
        // no new invitations until explicit acknowledgment, even once the clock is "fine" again
        clock.wall += 20_000
        expectError(ErrorCategory.CLOCK_UNRELIABLE) { a.e.createInvitation() }
        a.reload()
        expectError(ErrorCategory.CLOCK_UNRELIABLE) { a.e.createInvitation() }
        a.e.acknowledgeClockCorrection()
        val inv2 = a.e.createInvitation()
        val resp2 = Party().let { c -> c.e.acceptInvitation(c.e.inspect(inv2.text()) as InspectedInvitation, PairingApproval.of(a.id)) }
        val ir2 = a.e.inspect(resp2.responseText()) as InspectedResponse
        a.e.completePairing(ir2, approve(ir2))
        // the cancelled invitation never reopens
        expectError(ErrorCategory.PAIRING_CANCELLED) { a.e.completePairing(ir, approve(ir)) }
    }

    @Test
    fun unreliableClockFlagRetiresPending() {
        val clock = TestClock()
        val a = Party(clock)
        a.e.createInvitation()
        clock.reliable = false
        expectError(ErrorCategory.CLOCK_UNRELIABLE) { a.e.createInvitation() }
        assertEquals(TerminalReason.CLOCK_FAILURE, a.e.listInvitations().single().terminalReason)
        expectError(ErrorCategory.CLOCK_UNRELIABLE) { a.e.acknowledgeClockCorrection() }
        clock.reliable = true
        a.e.acknowledgeClockCorrection()
        a.e.createInvitation()
    }

    @Test
    fun replacementRequiresNamingTheExactOldRelationship() {
        val a = Party(); val b = Party()
        val first = pair(a, b)
        // second pairing between the same identities
        val inv = a.e.createInvitation()
        val ii = b.e.inspect(inv.text()) as InspectedInvitation
        expectError(ErrorCategory.PAIRING_CONFLICT) { b.e.acceptInvitation(ii, approve(ii)) }
        expectError(ErrorCategory.STATE_CHANGED) { b.e.acceptInvitation(ii, PairingApproval.replacing(a.id, RelationshipId(ByteArray(32)))) }
        val acc = b.e.acceptInvitation(ii, PairingApproval.replacing(a.id, first.relationshipId))
        assertNotEquals(first.relationshipId, acc.relationshipId)
        val states = b.e.relationships().associate { it.relationshipId to it.state }
        assertEquals(RelationshipState.REVOKED, states[first.relationshipId])
        assertEquals(RelationshipState.ACTIVE, states[acc.relationshipId])
        val ir = a.e.inspect(acc.responseText()) as InspectedResponse
        expectError(ErrorCategory.PAIRING_CONFLICT) { a.e.completePairing(ir, approve(ir)) }
        a.e.completePairing(ir, PairingApproval.replacing(b.id, first.relationshipId))
        // approval naming an already-replaced relationship is stale
        val inv3 = a.e.createInvitation()
        val ii3 = b.e.inspect(inv3.text()) as InspectedInvitation
        expectError(ErrorCategory.STATE_CHANGED) { b.e.acceptInvitation(ii3, PairingApproval.replacing(a.id, first.relationshipId)) }
    }

    @Test
    fun simultaneousPairingNeedsExplicitChoice() {
        val a = Party(); val b = Party()
        val invA = a.e.createInvitation(); val invB = b.e.createInvitation()
        // both respond to each other
        val respB = b.e.acceptInvitation(b.e.inspect(invA.text()) as InspectedInvitation, PairingApproval.of(a.id))
        // A already has... nothing ACTIVE yet; A accepting B's invitation creates A's responder relationship
        val respA = a.e.acceptInvitation(a.e.inspect(invB.text()) as InspectedInvitation, PairingApproval.of(b.id))
        // completing either transcript now conflicts with the ACTIVE responder relationship: no silent choice
        val irB = a.e.inspect(respB.responseText()) as InspectedResponse
        expectError(ErrorCategory.PAIRING_CONFLICT) { a.e.completePairing(irB, approve(irB)) }
        // users select A's invitation transcript: A replaces its responder relationship explicitly
        a.e.completePairing(irB, PairingApproval.replacing(b.id, respA.relationshipId))
        // B abandons its own invitation and the responder relationship it is not using
        b.e.cancelInvitation(invB.invitationId)
        val irA = b.e.inspect(respA.responseText()) as InspectedResponse
        expectError(ErrorCategory.PAIRING_CANCELLED) { b.e.completePairing(irA, PairingApproval.replacing(a.id, respB.relationshipId)) }
        assertEquals(respB.relationshipId, a.e.relationships().single { it.state == RelationshipState.ACTIVE }.relationshipId)
        assertEquals(respB.relationshipId, b.e.relationships().single { it.state == RelationshipState.ACTIVE }.relationshipId)
    }

    @Test
    fun collisionIndexRejectsDifferentBytesForSameInvitationId() {
        val a = Party(); val b = Party()
        val inv = a.e.createInvitation()
        b.e.acceptInvitation(b.e.inspect(inv.text()) as InspectedInvitation, PairingApproval.of(a.id))
        val ii = b.e.inspect(inv.text()) as InspectedInvitation
        val payload = Wire.encodeInvitationPayload(ii.invitationId.toByteArray(), CTX, a.e.publicIdentity.x25519PublicKey(), a.e.publicIdentity.ed25519PublicKey())
        // Ed25519 (RFC 8032) signing is deterministic: re-signing the identical payload reproduces the bytes.
        assertArrayEquals(inv.artifactBytes(), a.signInner(payload))
        // A second, equally valid Ed25519 signature over the identical payload (different nonce) gives
        // different invitation bytes with the same collision index (initiator, context, invitation ID).
        val cose = Wire.decodeCoseSign1(inv.artifactBytes(), 4096)
        val seed = a.ed25519SeedForTest()
        val sig2 = us.voidpoint.arqs.e2ee.feasibility.Ed25519Oracle.signWithNonce(seed, Wire.sigStructure(cose.payload), java.math.BigInteger.valueOf(123456789))
        val forged = Wire.encodeCoseSign1(cose.payload, sig2)
        assertFalse(forged.contentEquals(inv.artifactBytes()))
        val fi = b.e.inspectBytes(forged) as InspectedInvitation // valid signature
        assertEquals(ii.invitationId, fi.invitationId)
        expectError(ErrorCategory.PAIRING_CONFLICT) { b.e.acceptInvitation(fi, approve(fi)) }
        assertEquals(1, b.e.relationships().size)
    }

    @Test
    fun abandonedResponderRelationshipCanBeRevokedAndInitiatorStillRejectsLateResponse() {
        val clock = TestClock()
        val a = Party(clock); val b = Party()
        val inv = a.e.createInvitation(1000)
        val resp = b.e.acceptInvitation(b.e.inspect(inv.text()) as InspectedInvitation, PairingApproval.of(a.id))
        clock.advance(2000)
        val ir = a.e.inspect(resp.responseText()) as InspectedResponse
        expectError(ErrorCategory.PAIRING_EXPIRED) { a.e.completePairing(ir, approve(ir)) }
        assertTrue(b.e.revokeRelationship(resp.relationshipId))
        assertFalse(b.e.revokeRelationship(resp.relationshipId))
        expectError(ErrorCategory.PAIRING_ALREADY_USED) { b.e.acceptInvitation(b.e.inspect(inv.text()) as InspectedInvitation, PairingApproval.of(a.id)) }
    }

    @Test
    fun keyReuseAcrossDistinctPeerIdentitiesRejected() {
        val a = Party(); val b = Party()
        pair(a, b)
        // Forge an invitation from a "new identity" reusing B's Ed25519 key with a fresh X25519 key.
        // It must be signed by B's key (B is the only holder), so we use B's internal signer.
        val newX = Party().e.publicIdentity.x25519PublicKey()
        val invId = ByteArray(32) { 9 }
        val payload = Wire.encodeInvitationPayload(invId, CTX, newX, b.e.publicIdentity.ed25519PublicKey())
        val art = b.signInner(payload)
        val ii = a.e.inspectBytes(art) as InspectedInvitation
        expectError(ErrorCategory.KEY_REUSE) { a.e.acceptInvitation(ii, approve(ii)) }
        // and a peer presenting one of A's own keys
        val payload2 = Wire.encodeInvitationPayload(invId, CTX, a.e.publicIdentity.x25519PublicKey(), b.e.publicIdentity.ed25519PublicKey())
        val ii2 = a.e.inspectBytes(b.signInner(payload2)) as InspectedInvitation
        expectError(ErrorCategory.KEY_REUSE) { a.e.acceptInvitation(ii2, approve(ii2)) }
    }

    @Test
    fun pendingInvitationLimitAndLifetimeValidation() {
        val a = Party(config = E2eeConfig.builder().maxPendingInvitations(2).build())
        a.e.createInvitation(); a.e.createInvitation()
        expectError(ErrorCategory.LIMIT_EXCEEDED) { a.e.createInvitation() }
        expectError(ErrorCategory.INVALID_ARGUMENT) { a.e.createInvitation(0) }
        a.e.cancelInvitation(a.e.listInvitations().first().invitationId)
        expectError(ErrorCategory.INVALID_ARGUMENT) { a.e.createInvitation(Long.MAX_VALUE) }
    }

    @Test
    fun crashBeforeAndAfterCommitDuringPairing() {
        val mem = InMemorySecurityStore()
        val f = us.voidpoint.arqs.e2ee.testing.FaultInjectingSecurityStore(mem)
        val a = Party(); val b = Party(store = f)
        val inv = a.e.createInvitation()
        val ii = b.e.inspect(inv.text()) as InspectedInvitation
        f.failBeforeCommit.set(1)
        expectError(ErrorCategory.STORAGE_FAILURE) { b.e.acceptInvitation(ii, approve(ii)) }
        assertEquals(0, b.e.relationships().size) // nothing committed, no response exposed
        f.failAfterCommit.set(1)
        expectError(ErrorCategory.STORAGE_FAILURE) { b.e.acceptInvitation(ii, approve(ii)) }
        b.reload()
        val retry = b.e.acceptInvitation(ii, approve(ii)) // committed before the crash: exact stored response
        assertTrue(retry.retried)
        val ir = a.e.inspect(retry.responseText()) as InspectedResponse
        a.e.completePairing(ir, approve(ir))
        assertEquals(1, b.e.relationships().size)
    }

    @Test
    fun keySubstitutionInArtifactBreaksSelfSignature() {
        val a = Party(); val b = Party()
        val inv = a.e.createInvitation()
        val ii = b.e.inspect(inv.text()) as InspectedInvitation
        // identity claims B's signing key but is signed by A: verification with the embedded key fails
        val payload = Wire.encodeInvitationPayload(ii.invitationId.toByteArray(), CTX, a.e.publicIdentity.x25519PublicKey(), b.e.publicIdentity.ed25519PublicKey())
        expectError(ErrorCategory.INVALID_SIGNATURE) { Party().e.inspectBytes(a.signInner(payload)) }
        // swapped X25519 key with A's real signature over the original payload: bytes no longer match
        val c = Wire.decodeCoseSign1(inv.artifactBytes(), 4096)
        val swapped = Wire.encodeInvitationPayload(ii.invitationId.toByteArray(), CTX, b.e.publicIdentity.x25519PublicKey(), a.e.publicIdentity.ed25519PublicKey())
        expectError(ErrorCategory.INVALID_SIGNATURE) { Party().e.inspectBytes(Wire.encodeCoseSign1(swapped, c.signature)) }
    }
}
