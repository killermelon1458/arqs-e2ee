package us.voidpoint.arqs.e2ee

import us.voidpoint.arqs.e2ee.internal.CborWriter
import us.voidpoint.arqs.e2ee.internal.CodecException
import us.voidpoint.arqs.e2ee.internal.Crypto
import us.voidpoint.arqs.e2ee.internal.Ed25519Policy
import us.voidpoint.arqs.e2ee.internal.Wire
import us.voidpoint.arqs.e2ee.internal.X25519Policy
import us.voidpoint.arqs.e2ee.store.ClockRecord
import us.voidpoint.arqs.e2ee.store.IdentityRecord
import us.voidpoint.arqs.e2ee.store.InvitationRecord
import us.voidpoint.arqs.e2ee.store.InvitationState
import us.voidpoint.arqs.e2ee.store.KeyProtector
import us.voidpoint.arqs.e2ee.store.KeyUnavailableException
import us.voidpoint.arqs.e2ee.store.RelationshipRecord
import us.voidpoint.arqs.e2ee.store.RelationshipState
import us.voidpoint.arqs.e2ee.store.ReplayConflictException
import us.voidpoint.arqs.e2ee.store.ReplayRecord
import us.voidpoint.arqs.e2ee.store.ResponderRecord
import us.voidpoint.arqs.e2ee.store.ResponderState
import us.voidpoint.arqs.e2ee.store.Role
import us.voidpoint.arqs.e2ee.store.SecurityStore
import us.voidpoint.arqs.e2ee.store.StoreException
import us.voidpoint.arqs.e2ee.store.StoreTransaction
import us.voidpoint.arqs.e2ee.store.TerminalReason
import us.voidpoint.arqs.e2ee.store.TransactionConflictException
import java.util.Collections
import java.util.WeakHashMap

/**
 * ARQS E2EE V1 (`hpke-ed25519.v1`) engine for ONE local identity and its dedicated [SecurityStore].
 *
 * Thread-safety: instances are immutable apart from an internal registry of issued
 * [VerifiedMessage]s and may be shared between threads. Every state transition runs inside one
 * store transaction and re-reads the state it depends on, so concurrent pairing, revocation and
 * acceptance are correct provided the store honours the [SecurityStore] isolation contract
 * (serializable, or snapshot isolation with first-committer-wins; the engine writes explicit
 * conflict points via [StoreTransaction.bumpVersion] and re-runs an operation whose transaction
 * lost a [TransactionConflictException]). All clock readings used for invitation gates are
 * sampled inside the transaction that compares and persists them.
 * All methods block (cryptography and storage I/O); call them off UI threads. No coroutines.
 *
 * Errors: pairing/management methods throw [E2eeException]; [open] and [acceptVerified] return
 * classified results instead (PROTOCOL_V1.md §8.2) and never throw for untrusted input.
 */
public class E2ee private constructor(
    private val store: SecurityStore,
    private val config: E2eeConfig,
    private val clock: E2eeClock,
    private val keys: Crypto.LocalKeys,
    /** The local public identity (public values only). */
    public val publicIdentity: PublicIdentity,
    /** The single immutable application context of this identity. */
    public val context: ApplicationContext,
) {
    /**
     * Issued [VerifiedMessage]s (identity-keyed) mapped to the canonical replay tuple captured at
     * verification time; [acceptVerified] uses only this tuple, never caller-visible objects (KR-R6).
     */
    private val issued: MutableMap<VerifiedMessage, IssuedTuple> = Collections.synchronizedMap(WeakHashMap())

    /** PAIRING_DEFERRED results issued by [open], bound to SHA-256 of the exact envelope (KR-R3). */
    private val issuedDeferrals: MutableMap<OpenResult, ByteArray> = Collections.synchronizedMap(WeakHashMap())

    private class IssuedTuple(val rid: ByteArray, val sid: ByteArray, val mid: ByteArray, val digest: ByteArray)

    private val localId: ByteArray get() = publicIdentity.identityId.raw()

    public val identityId: IdentityId get() = publicIdentity.identityId

    override fun toString(): String = "E2ee(" + identityId.toHex() + ")"

    // ======================================================================== internals

    /** Transaction body result: commit always happens; [Fail] is thrown after commit. */
    private sealed class R<out T> {
        class Ok<T>(val value: T) : R<T>()
        class Fail(val category: ErrorCategory, val message: String) : R<Nothing>()
    }

    private class HandlerFailure(val original: Throwable) : Exception() {
        override fun fillInStackTrace(): Throwable = this
    }

    private fun <T> txRaw(body: (StoreTransaction) -> T): T = try {
        withConflictRetry(store, body)
    } catch (e: E2eeException) {
        throw e
    } catch (e: StoreException) {
        throw mapStore(e)
    } catch (e: RuntimeException) {
        throw E2eeException(ErrorCategory.STORAGE_FAILURE, "storage operation failed", e)
    }

    private fun <T> tx(body: (StoreTransaction) -> R<T>): T =
        when (val r = txRaw(body)) {
            is R.Ok -> r.value
            is R.Fail -> throw E2eeException(r.category, r.message)
        }

    /** Pairing/invitation conflict point: every pairing state transition of this identity bumps it. */
    private fun pairingConflictPoint(t: StoreTransaction) = t.bumpVersion(PAIRING_VERSION_KEY.copyOf())

    private fun requireSameIdentity(tx: StoreTransaction) {
        val rec = tx.readIdentity()
        if (rec == null || !rec.x25519Public.contentEquals(keys.x25519Public) ||
            !rec.ed25519Public.contentEquals(keys.ed25519Public) || rec.context != context.value
        ) throw E2eeException(ErrorCategory.IDENTITY_UNAVAILABLE, "local identity no longer present in store")
    }

    private fun sign(payload: ByteArray): ByteArray =
        Wire.encodeCoseSign1(payload, keys.sign(Wire.sigStructure(payload)))

    private fun isLocalKey(b: ByteArray) = b.contentEquals(keys.x25519Public) || b.contentEquals(keys.ed25519Public)

    private fun selfCheck(peer: PublicIdentity): R.Fail? = when {
        peer.identityId.raw().contentEquals(localId) -> R.Fail(ErrorCategory.SELF_PAIRING, "self-pairing rejected")
        isLocalKey(peer.xRaw()) || isLocalKey(peer.edRaw()) -> R.Fail(ErrorCategory.KEY_REUSE, "peer uses a local public key")
        else -> null
    }

    /**
     * Cross-peer key reuse (§6.4, Rev 4 / KR-R8). A key is reused when its bytes equal either
     * public key of another known peer identity (ACTIVE or REVOKED relationship). A known peer's
     * signing key was proven by self-signature, so matching it is rejected in any state. A known
     * peer's encryption key was never proven, so matching it is rejected only while that peer's
     * relationship is ACTIVE: a revoked squatter cannot block the key's real owner.
     */
    private fun keyReuse(rels: List<RelationshipRecord>, peer: PublicIdentity): R.Fail? {
        val x = peer.xRaw()
        val ed = peer.edRaw()
        for (r in rels) {
            if (r.peerIdentityId.contentEquals(peer.identityId.raw())) continue
            val signingKeyMatch = r.peerEd25519Public.contentEquals(x) || r.peerEd25519Public.contentEquals(ed)
            val encryptionKeyMatch = r.state == RelationshipState.ACTIVE &&
                (r.peerX25519Public.contentEquals(x) || r.peerX25519Public.contentEquals(ed))
            if (signingKeyMatch || encryptionKeyMatch) {
                return R.Fail(ErrorCategory.KEY_REUSE, "peer key already belongs to a different known identity")
            }
        }
        return null
    }

    /** Applies the §6.4 single-ACTIVE-relationship and explicit replacement rules. */
    private fun resolveReplacement(
        rels: List<RelationshipRecord>, peerId: ByteArray, approval: PairingApproval,
    ): R<RelationshipRecord?> {
        val activeSamePeer = rels.filter { it.state == RelationshipState.ACTIVE && it.peerIdentityId.contentEquals(peerId) }
        val named = approval.replacesRelationshipId ?: return if (activeSamePeer.isEmpty()) R.Ok(null)
        else R.Fail(ErrorCategory.PAIRING_CONFLICT, "an ACTIVE relationship with this peer exists; explicit replacement approval required")
        val target = rels.firstOrNull { it.relationshipId.contentEquals(named.raw()) }
        if (target == null || target.state != RelationshipState.ACTIVE) {
            return R.Fail(ErrorCategory.STATE_CHANGED, "relationship named for replacement is not ACTIVE")
        }
        if (activeSamePeer.any { !it.relationshipId.contentEquals(named.raw()) }) {
            return R.Fail(ErrorCategory.STATE_CHANGED, "a different ACTIVE relationship with this peer exists")
        }
        return R.Ok(target)
    }

    private fun revokeInTx(tx: StoreTransaction, rel: RelationshipRecord, now: Long) {
        tx.bumpVersion(relationshipVersionKey(rel.relationshipId))
        tx.writeRelationship(rel.revoked(now))
        for (r in tx.listResponders()) {
            if (r.relationshipId.contentEquals(rel.relationshipId) && r.state != ResponderState.REVOKED) {
                tx.writeResponder(r.withState(ResponderState.REVOKED))
            }
        }
    }

    private fun activeCount(rels: List<RelationshipRecord>) = rels.count { it.state == RelationshipState.ACTIVE }

    // ------------------------------------------------------------------ clock and expiry (§6.1)

    private class ClockCheck(val ok: Boolean, val now: Long, val mono: MonotonicTime?)

    /** Missing clock record while the identity exists = corrupt state, never a fresh store (KR-R4). */
    private fun readClockOrCorrupt(tx: StoreTransaction): ClockRecord =
        tx.readClock() ?: throw E2eeException(ErrorCategory.IDENTITY_UNAVAILABLE, "clock high-water record missing; security state corrupt")

    /**
     * Evaluates the wall clock against the persisted high-water mark. Both clocks are sampled HERE,
     * inside the caller's transaction (after its earlier reads), so concurrent operations cannot
     * commit a mark sampled later than this reading and cause a false rollback, and a stale reading
     * cannot complete an operation after expiry. On rollback or known unreliability every PENDING
     * invitation is retired (EXPIRED if monotonic evidence shows expiry, else CANCELLED/CLOCK_FAILURE)
     * and further invitation operations are blocked until [acknowledgeClockCorrection].
     *
     * [advance]: only local invitation operations (create/complete) advance the mark. The receive and
     * deferral paths, which run on unauthenticated input, compare but never advance it (KR-R5).
     */
    private fun checkClock(tx: StoreTransaction, advance: Boolean): ClockCheck {
        val c = readClockOrCorrupt(tx)
        val now = clock.wallMillis()
        val mono = clock.monotonic()
        if (!clock.isWallClockReliable() || now < c.highWaterMillis) {
            retirePendingForClockFailure(tx, now, mono)
            if (!c.awaitingAcknowledgment) tx.writeClock(ClockRecord(c.highWaterMillis, c.epoch, true))
            return ClockCheck(false, now, mono)
        }
        if (c.awaitingAcknowledgment) return ClockCheck(false, now, mono)
        if (advance && now > c.highWaterMillis) tx.writeClock(ClockRecord(now, c.epoch, false))
        return ClockCheck(true, now, mono)
    }

    private fun retirePendingForClockFailure(tx: StoreTransaction, @Suppress("UNUSED_PARAMETER") now: Long, mono: MonotonicTime?): Int {
        var n = 0
        for (inv in tx.listInvitations()) {
            if (inv.state != InvitationState.PENDING) continue
            // Monotonic evidence alone is trusted here; the wall clock is the unreliable input.
            val reason = monotonicExpiry(inv, mono)
            tx.writeInvitation(
                if (reason != null) inv.withState(InvitationState.EXPIRED, reason)
                else inv.withState(InvitationState.CANCELLED, TerminalReason.CLOCK_FAILURE),
            )
            n++
        }
        return n
    }

    private fun monotonicExpiry(inv: InvitationRecord, mono: MonotonicTime?): TerminalReason? {
        if (mono == null || inv.monotonicDomain == null || inv.monotonicDomain != mono.domain) return null
        val elapsed = mono.nanos - inv.monotonicCreatedNanos
        val limit = try { Math.multiplyExact(inv.lifetimeMillis, 1_000_000L) } catch (e: ArithmeticException) { Long.MAX_VALUE }
        return if (elapsed >= limit) TerminalReason.EXPIRED_MONOTONIC else null
    }

    private fun expiry(inv: InvitationRecord, now: Long, mono: MonotonicTime?): TerminalReason? =
        if (now >= inv.expiresAtMillis) TerminalReason.EXPIRED_WALL_CLOCK else monotonicExpiry(inv, mono)

    /** Persists EXPIRED for every newly observed expiry; returns invitations still PENDING. */
    private fun refreshPending(tx: StoreTransaction, now: Long, mono: MonotonicTime?): List<InvitationRecord> {
        val out = ArrayList<InvitationRecord>()
        for (inv in tx.listInvitations()) {
            if (inv.state != InvitationState.PENDING) continue
            val reason = expiry(inv, now, mono)
            if (reason != null) tx.writeInvitation(inv.withState(InvitationState.EXPIRED, reason)) else out += inv
        }
        return out
    }

    // ======================================================================== pairing API

    /** Creates and durably records a PENDING invitation with the configured default lifetime. */
    @Throws(E2eeException::class)
    public fun createInvitation(): CreatedInvitation = createInvitation(config.defaultInvitationLifetimeMillis)

    /** Creates and durably records a PENDING invitation; the artifact is returned only after commit. */
    @Throws(E2eeException::class)
    public fun createInvitation(lifetimeMillis: Long): CreatedInvitation {
        if (lifetimeMillis <= 0) throw E2eeException(ErrorCategory.INVALID_ARGUMENT, "lifetime must be positive")
        return tx { t ->
            requireSameIdentity(t)
            val ck = checkClock(t, advance = true)
            if (!ck.ok) return@tx R.Fail(ErrorCategory.CLOCK_UNRELIABLE, "clock rollback or unreliable clock; acknowledge correction first")
            val pending = refreshPending(t, ck.now, ck.mono)
            if (pending.size >= config.maxPendingInvitations) return@tx R.Fail(ErrorCategory.LIMIT_EXCEEDED, "too many pending invitations")
            val expires = try { Math.addExact(ck.now, lifetimeMillis) } catch (e: ArithmeticException) {
                return@tx R.Fail(ErrorCategory.INVALID_ARGUMENT, "expiry overflows")
            }
            var id: ByteArray
            do { id = Crypto.randomBytes(32) } while (t.readInvitation(id) != null)
            val payload = Wire.encodeInvitationPayload(id, context.value, keys.x25519Public, keys.ed25519Public)
            val artifact = sign(payload)
            pairingConflictPoint(t)
            t.writeInvitation(
                InvitationRecord(id, context.value, artifact, ck.now, expires, lifetimeMillis, ck.mono?.domain,
                    ck.mono?.nanos ?: 0L, InvitationState.PENDING, TerminalReason.NONE, null, null),
            )
            R.Ok(CreatedInvitation(InvitationId(id), artifact, expires))
        }
    }

    /** PENDING → CANCELLED. Cancelling an already-cancelled invitation is a no-op. */
    @Throws(E2eeException::class)
    public fun cancelInvitation(invitationId: InvitationId) {
        tx { t ->
            requireSameIdentity(t)
            val inv = t.readInvitation(invitationId.raw()) ?: return@tx R.Fail(ErrorCategory.UNKNOWN_INVITATION, "unknown invitation")
            when (inv.state) {
                InvitationState.CANCELLED -> R.Ok(Unit)
                InvitationState.CONSUMED -> R.Fail(ErrorCategory.PAIRING_ALREADY_USED, "invitation already consumed")
                InvitationState.EXPIRED -> R.Fail(ErrorCategory.PAIRING_EXPIRED, "invitation expired")
                InvitationState.PENDING -> {
                    pairingConflictPoint(t)
                    t.writeInvitation(inv.withState(InvitationState.CANCELLED, TerminalReason.USER_CANCELLED))
                    R.Ok(Unit)
                }
            }
        }
    }

    /** Lists initiator invitation records, persisting EXPIRED for any newly observed expiry. */
    @Throws(E2eeException::class)
    public fun listInvitations(): List<InvitationInfo> = tx { t ->
        requireSameIdentity(t)
        // Rev 4 §6.1 (KR4-01): never record EXPIRED from a wall clock that is reported unreliable or
        // rolled back; checkClock retires PENDING invitations by monotonic evidence only in that case.
        val ck = checkClock(t, advance = false)
        if (ck.ok) refreshPending(t, ck.now, ck.mono)
        R.Ok(t.listInvitations().map {
            InvitationInfo(InvitationId(it.invitationId), it.state, it.terminalReason, it.createdAtMillis,
                it.expiresAtMillis, it.relationshipId?.let(::RelationshipId))
        })
    }

    /**
     * Explicit local acknowledgment of a corrected clock (§6.1). If a rollback was detected (and
     * not yet acknowledged) or the current wall time is still below the high-water mark, every
     * remaining affected PENDING invitation is retired first (EXPIRED if monotonic evidence shows
     * expiry, else CANCELLED/CLOCK_FAILURE). Then a new high-water epoch starts at the current time
     * and invitation operations are unblocked. Returns the number of invitations retired by this
     * call (0 if none were still pending, e.g. because detection already retired them).
     */
    @Throws(E2eeException::class)
    public fun acknowledgeClockCorrection(): Int = tx { t ->
        requireSameIdentity(t)
        val c = readClockOrCorrupt(t)
        val now = clock.wallMillis()
        if (!clock.isWallClockReliable()) return@tx R.Fail(ErrorCategory.CLOCK_UNRELIABLE, "clock still reported unreliable")
        val affected = c.awaitingAcknowledgment || now < c.highWaterMillis
        val retired = if (affected) retirePendingForClockFailure(t, now, clock.monotonic()) else 0
        pairingConflictPoint(t)
        t.writeClock(ClockRecord(now, c.epoch + 1, false))
        R.Ok(retired)
    }

    /** Read-only strict inspection of `e2ee1:` text. Never mutates state or establishes trust. */
    @Throws(E2eeException::class)
    public fun inspect(artifactText: String): InspectedArtifact = inspectBytes(ArtifactText.decode(artifactText))

    /** Read-only strict inspection of raw artifact bytes. */
    @Throws(E2eeException::class)
    public fun inspectBytes(artifact: ByteArray): InspectedArtifact {
        if (artifact.size > Wire.MAX_ARTIFACT_BYTES) throw E2eeException(ErrorCategory.INVALID_ARTIFACT, "artifact too large")
        val bytes = artifact.copyOf()
        try {
            val cose = Wire.decodeCoseSign1(bytes, Wire.MAX_ARTIFACT_BYTES)
            val pp = Wire.decodePairingPayload(cose.payload)
            val raw = pp.invitation?.identity ?: pp.response!!.identity
            if (!Crypto.ed25519Verify(raw.ed, Wire.sigStructure(cose.payload), cose.signature)) {
                throw E2eeException(ErrorCategory.INVALID_SIGNATURE, "artifact signature invalid")
            }
            val ctx = pp.invitation?.context ?: pp.response!!.context
            if (ctx != context.value) throw E2eeException(ErrorCategory.CONTEXT_MISMATCH, "artifact context differs from local context")
            val peer = PublicIdentity.trusted(raw.x, raw.ed)
            val appCtx = ApplicationContext.of(ctx)
            pp.invitation?.let {
                return InspectedInvitation(bytes, peer, appCtx, InvitationId(it.invitationId), Digest32(Wire.sha256(bytes)))
            }
            val r = pp.response!!
            return InspectedResponse(bytes, peer, appCtx, InvitationId(r.invitationId), Digest32(r.invitationHash))
        } catch (e: CodecException) {
            throw E2eeException(e.category, e.message ?: "invalid artifact")
        }
    }

    /**
     * Responder: after the user's explicit approval of the inspected invitation, atomically records
     * RESPONDED + ACTIVE relationship and returns the response (§6.2). An exact retry of the same
     * invitation while the relationship is ACTIVE returns the identical stored response.
     */
    @Throws(E2eeException::class)
    public fun acceptInvitation(invitation: InspectedInvitation, approval: PairingApproval): AcceptedInvitation {
        val insp = inspectBytes(invitation.raw()) as? InspectedInvitation
            ?: throw E2eeException(ErrorCategory.INVALID_ARGUMENT, "not an invitation")
        val peer = insp.peerIdentity
        if (approval.approvedPeerIdentityId != peer.identityId) {
            throw E2eeException(ErrorCategory.APPROVAL_MISMATCH, "approval does not name this peer identity")
        }
        selfCheck(peer)?.let { throw E2eeException(it.category, it.message) }
        val h = insp.invitationHash.raw()
        return tx { t ->
            requireSameIdentity(t)
            val existing = t.readResponder(h)
            if (existing != null) {
                if (existing.state == ResponderState.REVOKED) return@tx R.Fail(ErrorCategory.PAIRING_ALREADY_USED, "invitation was revoked or abandoned")
                val rel = t.readRelationship(existing.relationshipId)
                if (rel == null || rel.state != RelationshipState.ACTIVE) return@tx R.Fail(ErrorCategory.PEER_REVOKED, "relationship revoked")
                return@tx R.Ok(AcceptedInvitation(RelationshipId(existing.relationshipId), peer.identityId, existing.responseBytes, true))
            }
            val coll = t.findResponderByCollisionIndex(peer.identityId.raw(), insp.context.value, insp.invitationId.raw())
            if (coll != null && !coll.invitationHash.contentEquals(h)) {
                return@tx R.Fail(ErrorCategory.PAIRING_CONFLICT, "different invitation bytes for an already answered invitation ID")
            }
            val rels = t.listRelationships()
            keyReuse(rels, peer)?.let { return@tx it }
            val replacement = when (val r = resolveReplacement(rels, peer.identityId.raw(), approval)) {
                is R.Fail -> return@tx r
                is R.Ok -> r.value
            }
            if (activeCount(rels) - (if (replacement != null) 1 else 0) >= config.maxRelationships) {
                return@tx R.Fail(ErrorCategory.LIMIT_EXCEEDED, "too many relationships")
            }
            val payload = Wire.encodeResponsePayload(insp.invitationId.raw(), h, context.value, keys.x25519Public, keys.ed25519Public)
            val response = sign(payload)
            val relId = Wire.relationshipId(h, Wire.sha256(response))
            if (t.readRelationship(relId) != null) return@tx R.Fail(ErrorCategory.PAIRING_CONFLICT, "relationship ID collision")
            val now = clock.wallMillis()
            pairingConflictPoint(t)
            replacement?.let { revokeInTx(t, it, now) }
            t.writeRelationship(
                RelationshipRecord(relId, peer.identityId.raw(), peer.xRaw(), peer.edRaw(), context.value, Wire.PROFILE,
                    Role.RESPONDER, RelationshipState.ACTIVE, now, 0L),
            )
            t.writeResponder(
                ResponderRecord(h, peer.identityId.raw(), insp.context.value, insp.invitationId.raw(), insp.raw(), response,
                    relId, ResponderState.RESPONDED),
            )
            R.Ok(AcceptedInvitation(RelationshipId(relId), peer.identityId, response, false))
        }
    }

    /**
     * Initiator: after explicit approval of the inspected response, validates the exact pending
     * invitation, expiry and conflicts, and atomically creates the ACTIVE relationship and CONSUMED
     * record (§6.2, §6.4). Retrying the exact accepted response returns the existing relationship.
     */
    @Throws(E2eeException::class)
    public fun completePairing(response: InspectedResponse, approval: PairingApproval): CompletedPairing {
        val insp = inspectBytes(response.raw()) as? InspectedResponse
            ?: throw E2eeException(ErrorCategory.INVALID_ARGUMENT, "not a response")
        val peer = insp.peerIdentity
        if (approval.approvedPeerIdentityId != peer.identityId) {
            throw E2eeException(ErrorCategory.APPROVAL_MISMATCH, "approval does not name this peer identity")
        }
        selfCheck(peer)?.let { throw E2eeException(it.category, it.message) }
        val respBytes = insp.raw()
        return tx { t ->
            requireSameIdentity(t)
            val inv = t.readInvitation(insp.invitationId.raw()) ?: return@tx R.Fail(ErrorCategory.UNKNOWN_INVITATION, "no such invitation")
            if (inv.context != insp.context.value) return@tx R.Fail(ErrorCategory.CONTEXT_MISMATCH, "context differs from invitation")
            if (!Wire.sha256(inv.artifactBytes).contentEquals(insp.invitationHash.raw())) {
                return@tx R.Fail(ErrorCategory.PAIRING_CONFLICT, "response binds a different invitation")
            }
            when (inv.state) {
                InvitationState.CONSUMED -> {
                    val relId = inv.relationshipId
                    val rel = relId?.let { t.readRelationship(it) }
                    return@tx if (inv.acceptedResponseBytes?.contentEquals(respBytes) == true && rel != null) {
                        if (rel.state == RelationshipState.ACTIVE) R.Ok(CompletedPairing(RelationshipId(relId), peer.identityId, true))
                        else R.Fail(ErrorCategory.PEER_REVOKED, "relationship revoked; no reactivation")
                    } else R.Fail(ErrorCategory.PAIRING_ALREADY_USED, "invitation already consumed by a different response")
                }
                InvitationState.CANCELLED -> return@tx R.Fail(ErrorCategory.PAIRING_CANCELLED, "invitation cancelled")
                InvitationState.EXPIRED -> return@tx R.Fail(ErrorCategory.PAIRING_EXPIRED, "invitation expired")
                InvitationState.PENDING -> Unit
            }
            val ck = checkClock(t, advance = true)
            if (!ck.ok) return@tx R.Fail(ErrorCategory.CLOCK_UNRELIABLE, "clock rollback or unreliable clock; invitation retired")
            expiry(inv, ck.now, ck.mono)?.let {
                t.writeInvitation(inv.withState(InvitationState.EXPIRED, it))
                return@tx R.Fail(ErrorCategory.PAIRING_EXPIRED, "invitation expired")
            }
            val rels = t.listRelationships()
            keyReuse(rels, peer)?.let { return@tx it }
            val replacement = when (val r = resolveReplacement(rels, peer.identityId.raw(), approval)) {
                is R.Fail -> return@tx r
                is R.Ok -> r.value
            }
            if (activeCount(rels) - (if (replacement != null) 1 else 0) >= config.maxRelationships) {
                return@tx R.Fail(ErrorCategory.LIMIT_EXCEEDED, "too many relationships")
            }
            val relId = Wire.relationshipId(insp.invitationHash.raw(), Wire.sha256(respBytes))
            if (t.readRelationship(relId) != null) return@tx R.Fail(ErrorCategory.PAIRING_CONFLICT, "relationship ID collision")
            pairingConflictPoint(t)
            replacement?.let { revokeInTx(t, it, ck.now) }
            t.writeRelationship(
                RelationshipRecord(relId, peer.identityId.raw(), peer.xRaw(), peer.edRaw(), context.value, Wire.PROFILE,
                    Role.INITIATOR, RelationshipState.ACTIVE, ck.now, 0L),
            )
            t.writeInvitation(inv.consumed(respBytes, relId))
            R.Ok(CompletedPairing(RelationshipId(relId), peer.identityId, false))
        }
    }

    /** Enumerates all relationships including REVOKED tombstones. */
    @Throws(E2eeException::class)
    public fun relationships(): List<RelationshipInfo> = tx { t ->
        requireSameIdentity(t)
        R.Ok(t.listRelationships().map {
            RelationshipInfo(RelationshipId(it.relationshipId), PublicIdentity.trusted(it.peerX25519Public, it.peerEd25519Public),
                ApplicationContext.of(it.context), it.profile, it.role, it.state, it.createdAtMillis)
        })
    }

    /**
     * Immediate local revocation (terminal; responder records follow). Returns false if it was
     * already REVOKED. Does not affect remote state or already-delivered plaintext.
     */
    @Throws(E2eeException::class)
    public fun revokeRelationship(relationshipId: RelationshipId): Boolean = tx { t ->
        requireSameIdentity(t)
        val rel = t.readRelationship(relationshipId.raw()) ?: return@tx R.Fail(ErrorCategory.UNKNOWN_PEER, "unknown relationship")
        if (rel.state == RelationshipState.REVOKED) return@tx R.Ok(false)
        pairingConflictPoint(t)
        revokeInTx(t, rel, clock.wallMillis())
        R.Ok(true)
    }

    // ======================================================================== messaging

    /**
     * Seals [payload] for the ACTIVE relationship: resolves the pinned peer key and profile from local
     * trust state, generates a fresh message ID, signs the inner message and HPKE-encrypts it with
     * fresh randomness. Store the returned envelope for retries; prefer retransmitting it unchanged.
     */
    @Throws(E2eeException::class)
    public fun seal(relationshipId: RelationshipId, payload: ByteArray): SealedMessage {
        if (payload.size > config.maxPayloadBytes) throw E2eeException(ErrorCategory.PAYLOAD_TOO_LARGE, "payload exceeds configured limit")
        val data = payload.copyOf()
        val rel = tx { t ->
            requireSameIdentity(t)
            val r = t.readRelationship(relationshipId.raw()) ?: return@tx R.Fail(ErrorCategory.UNKNOWN_PEER, "unknown relationship")
            if (r.state != RelationshipState.ACTIVE) return@tx R.Fail(ErrorCategory.PEER_REVOKED, "relationship revoked")
            R.Ok(r)
        }
        if (rel.context != context.value) throw E2eeException(ErrorCategory.CONTEXT_MISMATCH, "relationship context mismatch")
        if (rel.profile != Wire.PROFILE) throw E2eeException(ErrorCategory.UNSUPPORTED_PROFILE, "unsupported relationship profile")
        val peerX = rel.peerX25519Public
        if (!X25519Policy.isAcceptable(peerX)) throw E2eeException(ErrorCategory.INVALID_KEY, "pinned peer key invalid")
        val peerId = rel.peerIdentityId
        val mid = Crypto.randomBytes(16)
        val inner = Wire.encodeMessagePayload(context.value, rel.relationshipId, localId, peerId, mid, data)
        val signed = sign(inner)
        val encCt = Crypto.hpkeSeal(peerX, Wire.hpkeInfo(peerId), signed)
        return SealedMessage(relationshipId, MessageId(mid), Wire.encodeEnvelope(peerId, encCt))
    }

    /**
     * Authenticates an envelope (§8.1 steps 1–5). Returns VERIFIED with an immutable
     * [VerifiedMessage], or a classified non-acceptance. Has no acceptance side effects and never
     * mutates replay records (it may persist EXPIRED/clock-failure invitation transitions).
     * Callers must bound rate/concurrency/bytes of untrusted inputs before calling (§10).
     */
    public fun open(envelope: ByteArray): OpenResult {
        try {
            if (envelope.size > config.maxEnvelopeBytes) return OpenResult.reject(ErrorCategory.PAYLOAD_TOO_LARGE)
            val env = try { Wire.decodeEnvelope(envelope, config.maxEnvelopeBytes) } catch (e: CodecException) {
                return OpenResult.reject(e.category)
            }
            if (!env.recipientId.contentEquals(localId)) return OpenResult.reject(ErrorCategory.WRONG_RECIPIENT)
            // §5.1/§8.1: strict `enc` validation before any provider use (providers mask/reduce, K-01).
            if (!X25519Policy.isAcceptable(env.encAndCt.copyOfRange(0, 32))) return OpenResult.reject(ErrorCategory.INVALID_KEY)
            val signed = keys.hpkeOpen(env.encAndCt, Wire.hpkeInfo(localId)) ?: return OpenResult.reject(ErrorCategory.DECRYPTION_FAILED)
            val cose: Wire.CoseSign1
            val msg: Wire.Message
            try {
                cose = Wire.decodeCoseSign1(signed, config.maxEnvelopeBytes)
                msg = Wire.decodeMessagePayload(cose.payload, config.maxPayloadBytes)
            } catch (e: CodecException) {
                return OpenResult.reject(e.category)
            }
            if (msg.context != context.value) return OpenResult.reject(ErrorCategory.CONTEXT_MISMATCH)
            if (!msg.recipientId.contentEquals(localId) || !msg.recipientId.contentEquals(env.recipientId)) {
                return OpenResult.reject(ErrorCategory.WRONG_RECIPIENT)
            }
            // Rev 3 §8.2.1 key-independent signature checks (64 bytes, S < L, R canonical and not
            // small-order). Applied to every message, so in particular before any deferral.
            if (!Ed25519Policy.isAcceptableSignatureEncoding(cose.signature)) return OpenResult.reject(ErrorCategory.INVALID_SIGNATURE)
            class Lookup(val rel: RelationshipRecord?, val deferral: OpenResult?)
            val lk = txRaw { t ->
                requireSameIdentity(t)
                val rel = t.readRelationship(msg.relationshipId)
                if (rel != null) Lookup(rel, null) else Lookup(null, deferralDecision(t, envelope))
            }
            // A tombstone whose ID equals the inner relationship ID is found above and rejected below
            // (PEER_REVOKED); the unauthenticated sender ID is never used to reject (a revoked peer
            // may legitimately re-pair).
            val rel = lk.rel ?: return lk.deferral!!.also {
                if (it.status == OpenResult.Status.PAIRING_DEFERRED) issuedDeferrals[it] = Wire.sha256(envelope)
            }
            if (rel.state != RelationshipState.ACTIVE) return OpenResult.reject(ErrorCategory.PEER_REVOKED)
            if (!rel.peerIdentityId.contentEquals(msg.senderId)) return OpenResult.reject(ErrorCategory.UNKNOWN_PEER)
            if (rel.context != msg.context) return OpenResult.reject(ErrorCategory.CONTEXT_MISMATCH)
            if (rel.profile != Wire.PROFILE) return OpenResult.reject(ErrorCategory.UNSUPPORTED_PROFILE)
            if (!Crypto.ed25519Verify(rel.peerEd25519Public, Wire.sigStructure(cose.payload), cose.signature)) {
                return OpenResult.reject(ErrorCategory.INVALID_SIGNATURE)
            }
            val digest = Wire.sha256(cose.payload)
            val vm = VerifiedMessage.create(
                RelationshipId(msg.relationshipId), IdentityId(msg.senderId), IdentityId(msg.recipientId),
                MessageId(msg.messageId), context, Digest32(digest), msg.payload,
            )
            issued[vm] = IssuedTuple(msg.relationshipId.copyOf(), msg.senderId.copyOf(), msg.messageId.copyOf(), digest.copyOf())
            return OpenResult.verified(vm)
        } catch (e: E2eeException) {
            return when (e.category) {
                ErrorCategory.IDENTITY_UNAVAILABLE -> OpenResult.identityUnavailable()
                else -> OpenResult.transient(e.category)
            }
        }
    }

    /**
     * Transactional replay/acceptance contract (§9). Inside ONE store transaction: re-checks that the
     * relationship is still ACTIVE with the same pinned sender, looks up the replay key, and for a new
     * message calls [handler] (the application's inbox write) and inserts the replay record. If the
     * handler throws, everything is rolled back and TRANSIENT is returned. A concurrent duplicate
     * insertion is reclassified against the committed digest; a lost write-write conflict (e.g. a
     * concurrent revocation under snapshot isolation) re-runs the whole check. Only ACCEPTED/DUPLICATE
     * allow the carrier to release custody.
     *
     * Only the canonical (relationship, sender, message ID, digest) tuple captured when [open] issued
     * [message] is used; [handler] receives a message rebuilt from that tuple. The transaction passed
     * to [handler] is the engine's own [StoreTransaction] (so the application can write its rows in
     * the same transaction); the handler MUST NOT call security-record methods on it.
     */
    public fun acceptVerified(message: VerifiedMessage, handler: AcceptanceHandler): AcceptanceResult {
        // The canonical tuple captured by open(); caller-visible objects are never trusted (KR-R6).
        val tuple = issued[message]
            ?: return AcceptanceResult(ReceiveOutcome.PERMANENT_REJECT, ErrorCategory.INVALID_ARGUMENT, null)
        val rid = tuple.rid.copyOf()
        val sid = tuple.sid.copyOf()
        val mid = tuple.mid.copyOf()
        val digest = tuple.digest.copyOf()
        // The handler sees a message rebuilt from the canonical tuple (same values as issued).
        val canonical = VerifiedMessage.create(
            RelationshipId(rid), IdentityId(sid), publicIdentity.identityId, MessageId(mid), context, Digest32(digest), message.payload(),
        )
        var lastConflict: Throwable? = null
        repeat(MAX_CONFLICT_ATTEMPTS) { attempt ->
            try {
                return store.inTransaction { t ->
                    requireSameIdentity(t)
                    val rel = t.readRelationship(rid)
                        ?: return@inTransaction AcceptanceResult(ReceiveOutcome.PERMANENT_REJECT, ErrorCategory.UNKNOWN_PEER, null)
                    if (rel.state != RelationshipState.ACTIVE) {
                        return@inTransaction AcceptanceResult(ReceiveOutcome.PERMANENT_REJECT, ErrorCategory.PEER_REVOKED, null)
                    }
                    if (!rel.peerIdentityId.contentEquals(sid)) {
                        return@inTransaction AcceptanceResult(ReceiveOutcome.PERMANENT_REJECT, ErrorCategory.UNKNOWN_PEER, null)
                    }
                    val existing = t.readReplay(rid, sid, mid)
                    if (existing != null) {
                        return@inTransaction if (existing.contentDigest.contentEquals(digest)) {
                            AcceptanceResult(ReceiveOutcome.DUPLICATE, null, null)
                        } else AcceptanceResult(ReceiveOutcome.PERMANENT_REJECT, ErrorCategory.MESSAGE_ID_CONFLICT, null)
                    }
                    // Conflict point shared with revocation: under snapshot isolation a revocation
                    // committed while this transaction is open makes this one fail and re-run (KR-R1).
                    // Only the ACCEPTED path writes it; DUPLICATE/reject classifications are read-only.
                    t.bumpVersion(relationshipVersionKey(rid))
                    try {
                        handler.onNewMessage(t, canonical)
                    } catch (e: Throwable) {
                        if (e is ReplayConflictException) throw e
                        throw HandlerFailure(e)
                    }
                    t.insertReplay(ReplayRecord(rid, sid, mid, digest))
                    AcceptanceResult(ReceiveOutcome.ACCEPTED, null, null)
                }
            } catch (e: ReplayConflictException) {
                lastConflict = e // lost a concurrent unique insertion: reclassify in a fresh transaction
            } catch (e: TransactionConflictException) {
                lastConflict = e // lost a write-write conflict (e.g. concurrent revocation): re-check
                if (!conflictBackoff(attempt + 1)) return AcceptanceResult(ReceiveOutcome.TRANSIENT, ErrorCategory.STORAGE_FAILURE, e)
            } catch (e: HandlerFailure) {
                return AcceptanceResult(ReceiveOutcome.TRANSIENT, ErrorCategory.APPLICATION_FAILURE, e.original)
            } catch (e: E2eeException) {
                return if (e.category == ErrorCategory.IDENTITY_UNAVAILABLE) {
                    AcceptanceResult(ReceiveOutcome.IDENTITY_UNAVAILABLE, e.category, e)
                } else AcceptanceResult(ReceiveOutcome.TRANSIENT, e.category, e)
            } catch (e: StoreException) {
                return if (e.kind == StoreException.Kind.CORRUPT) {
                    AcceptanceResult(ReceiveOutcome.IDENTITY_UNAVAILABLE, ErrorCategory.IDENTITY_UNAVAILABLE, e)
                } else AcceptanceResult(ReceiveOutcome.TRANSIENT, ErrorCategory.STORAGE_FAILURE, e)
            } catch (e: Exception) {
                return AcceptanceResult(ReceiveOutcome.TRANSIENT, ErrorCategory.STORAGE_FAILURE, e)
            }
        }
        return AcceptanceResult(ReceiveOutcome.TRANSIENT, ErrorCategory.STORAGE_FAILURE, lastConflict)
    }

    /**
     * Rev 3 pre-deferral rule, final steps (all key-independent checks already passed): an
     * eligible PENDING, unexpired invitation must exist and bounded deferral capacity must admit
     * the exact ciphertext (an existing custody entry counts as admitted; a terminal marker or an
     * exhausted quota rejects). Runs inside the lookup transaction.
     */
    private fun deferralDecision(t: StoreTransaction, envelope: ByteArray): OpenResult {
        val a = deferredEnvelopes().admit(t, envelope, Wire.sha256(envelope))
        return when (a.decision) {
            DeferredEnvelopes.Decision.STORED, DeferredEnvelopes.Decision.ALREADY_STORED ->
                OpenResult.deferred(a.eligible.map(::InvitationId))
            DeferredEnvelopes.Decision.REJECTED_QUOTA -> OpenResult.reject(ErrorCategory.LIMIT_EXCEEDED)
            DeferredEnvelopes.Decision.REJECTED_EXPIRED, DeferredEnvelopes.Decision.NOT_DEFERRABLE ->
                OpenResult.reject(ErrorCategory.UNKNOWN_PEER)
        }
    }

    /** Deferred-envelope custody helper bound to this engine (§8.2). */
    public fun deferredEnvelopes(): DeferredEnvelopes = DeferredEnvelopes.create(this, store, config, clock)

    /**
     * PENDING unexpired invitation IDs, or null while the clock is unreliable/rolled back. Used by
     * the receive/deferral paths: compares against the high-water mark but never advances it.
     */
    @JvmSynthetic
    internal fun pendingInvitationIds(t: StoreTransaction): List<ByteArray>? = deferralTime(t).pending

    /**
     * One clock sample for deferral bookkeeping (§8.2 rule 7), taken inside [t]: [wallUsable] is
     * true only if the wall clock is reported reliable, no clock failure awaits acknowledgment and
     * the wall time is not below the high-water mark (§6.1); [pending] is the PENDING unexpired
     * invitation IDs, or null when the wall clock is not usable.
     */
    internal class DeferralTime(val wallUsable: Boolean, val now: Long, val mono: MonotonicTime?, val pending: List<ByteArray>?)

    @JvmSynthetic
    internal fun deferralTime(t: StoreTransaction): DeferralTime {
        val ck = checkClock(t, advance = false)
        val pending = if (ck.ok) refreshPending(t, ck.now, ck.mono).map { it.invitationId } else null
        return DeferralTime(ck.ok, ck.now, ck.mono, pending)
    }

    @JvmSynthetic
    internal fun verifyIdentityInTx(t: StoreTransaction) = requireSameIdentity(t)

    /**
     * The inner relationship ID of an envelope addressed to this identity, or null if it does not
     * decrypt and parse. Used only by deferral bookkeeping to detect, inside its own transaction, a
     * relationship established after [open] classified the envelope (PR4-08).
     */
    @JvmSynthetic
    internal fun innerRelationshipId(envelope: ByteArray): ByteArray? = try {
        val env = Wire.decodeEnvelope(envelope, config.maxEnvelopeBytes)
        if (!env.recipientId.contentEquals(localId) || !X25519Policy.isAcceptable(env.encAndCt.copyOfRange(0, 32))) null
        else keys.hpkeOpen(env.encAndCt, Wire.hpkeInfo(localId))?.let { signed ->
            Wire.decodeMessagePayload(Wire.decodeCoseSign1(signed, config.maxEnvelopeBytes).payload, config.maxPayloadBytes).relationshipId
        }
    } catch (e: Exception) {
        null // undecodable or keys unavailable: no stale-classification retry; open() decides
    }

    /** True iff [result] is a PAIRING_DEFERRED result issued by this engine's [open] for exactly [envelopeDigest]. */
    @JvmSynthetic
    internal fun isIssuedDeferral(result: OpenResult, envelopeDigest: ByteArray): Boolean =
        issuedDeferrals[result]?.contentEquals(envelopeDigest) == true

    // ======================================================================== lifecycle

    /** Result of an explicit identity reset. */
    public class ResetResult internal constructor(
        public val engine: E2ee,
        /** Relationships that were ACTIVE under the old identity; schedule transport cleanup for them. */
        public val revokedRelationships: List<RelationshipId>,
    )

    /** Whether a store holds an identity. Does not unwrap keys. */
    public enum class IdentityStatus { ABSENT, PRESENT }

    public companion object {
        private const val KEY_BLOB_VERSION: Byte = 1
        private const val MAX_CONFLICT_ATTEMPTS = 16
        private val PAIRING_VERSION_KEY = "pairing".toByteArray(Charsets.US_ASCII)
        private val DEFERRAL_VERSION_KEY = "deferral".toByteArray(Charsets.US_ASCII)

        @JvmSynthetic
        internal fun relationshipVersionKey(rid: ByteArray): ByteArray = "rel".toByteArray(Charsets.US_ASCII) + rid

        @JvmSynthetic
        internal fun deferralVersionKey(): ByteArray = DEFERRAL_VERSION_KEY.copyOf()

        /**
         * Runs [body] in one store transaction, re-running it (bounded) in a fresh transaction when the
         * store reports a lost write-write conflict. Every body re-reads the state it depends on.
         */
        @JvmSynthetic
        internal fun <T> withConflictRetry(store: SecurityStore, body: (StoreTransaction) -> T): T {
            var attempt = 0
            while (true) {
                try {
                    return store.inTransaction { body(it) }
                } catch (e: TransactionConflictException) {
                    if (++attempt >= MAX_CONFLICT_ATTEMPTS || !conflictBackoff(attempt)) throw e
                }
            }
        }

        /**
         * Randomized exponential backoff before re-running a transaction that lost a conflict, so
         * symmetric contenders do not keep colliding. Returns false if the thread was interrupted.
         */
        @JvmSynthetic
        internal fun conflictBackoff(attempt: Int): Boolean {
            if (attempt <= 1) return true
            val bound = 1L shl minOf(attempt, 7) // up to ~128 ms
            return try {
                Thread.sleep(java.util.concurrent.ThreadLocalRandom.current().nextLong(bound))
                true
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                false
            }
        }

        @JvmSynthetic
        internal fun mapStore(e: StoreException): E2eeException = when (e.kind) {
            StoreException.Kind.CORRUPT -> E2eeException(ErrorCategory.IDENTITY_UNAVAILABLE, "security state corrupt", e)
            else -> E2eeException(ErrorCategory.STORAGE_FAILURE, "storage unavailable", e)
        }

        @JvmSynthetic
        internal fun keyAad(ctx: String, x: ByteArray, ed: ByteArray): ByteArray {
            val w = CborWriter().array(4).text("arqs-e2ee.local-keys").uint(1).text(ctx)
            return Wire.writeIdentity(w, x, ed).toByteArray()
        }

        private fun <T> storeCall(store: SecurityStore, body: (StoreTransaction) -> T): T = try {
            withConflictRetry(store, body)
        } catch (e: E2eeException) {
            throw e
        } catch (e: StoreException) {
            throw mapStore(e)
        } catch (e: RuntimeException) {
            throw E2eeException(ErrorCategory.STORAGE_FAILURE, "storage operation failed", e)
        }

        @JvmStatic
        @Throws(E2eeException::class)
        public fun probe(store: SecurityStore): IdentityStatus =
            if (storeCall(store) { it.readIdentity() } == null) IdentityStatus.ABSENT else IdentityStatus.PRESENT

        private class NewIdentity(val keys: Crypto.LocalKeys, val record: IdentityRecord)

        private fun generate(protector: KeyProtector, ctx: ApplicationContext, clock: E2eeClock): NewIdentity {
            val (xsk, seed) = Crypto.LocalKeys.generatePrivate()
            val plain = ByteArray(65)
            try {
                val keys = Crypto.LocalKeys.fromPrivate(xsk, seed)
                if (!Wire.isAcceptableIdentityKeys(keys.x25519Public, keys.ed25519Public)) {
                    throw E2eeException(ErrorCategory.INVALID_KEY, "generated key failed validation")
                }
                plain[0] = KEY_BLOB_VERSION
                System.arraycopy(xsk, 0, plain, 1, 32)
                System.arraycopy(seed, 0, plain, 33, 32)
                val wrapped = try {
                    protector.wrap(plain, keyAad(ctx.value, keys.x25519Public, keys.ed25519Public))
                } catch (e: KeyUnavailableException) {
                    throw E2eeException(ErrorCategory.KEY_UNAVAILABLE, "key protection unavailable", e)
                }
                return NewIdentity(keys, IdentityRecord(ctx.value, keys.x25519Public, keys.ed25519Public, wrapped, clock.wallMillis()))
            } finally {
                Crypto.zeroize(xsk, seed, plain)
            }
        }

        /**
         * First initialization: generates independent X25519 and Ed25519 keys, protects them with
         * [protector] and persists the identity atomically before returning. Fails with
         * IDENTITY_ALREADY_EXISTS if the store already holds an identity (never overwrites).
         */
        @JvmStatic
        @JvmOverloads
        @Throws(E2eeException::class)
        public fun initialize(
            store: SecurityStore,
            protector: KeyProtector,
            context: ApplicationContext,
            config: E2eeConfig = E2eeConfig.defaults(),
            clock: E2eeClock = E2eeClock.system(),
        ): E2ee {
            val n = generate(protector, context, clock)
            storeCall(store) { t ->
                if (t.readIdentity() != null) throw E2eeException(ErrorCategory.IDENTITY_ALREADY_EXISTS, "store already holds an identity")
                t.writeIdentity(n.record)
                t.writeClock(ClockRecord(clock.wallMillis(), 0, false))
            }
            return E2ee(store, config, clock, n.keys, PublicIdentity.trusted(n.keys.x25519Public, n.keys.ed25519Public), context)
        }

        /**
         * Loads an existing identity. Never creates or regenerates keys: an absent identity throws
         * IDENTITY_NOT_INITIALIZED, corrupt state or confirmed key loss IDENTITY_UNAVAILABLE,
         * temporarily unavailable key storage KEY_UNAVAILABLE, storage errors STORAGE_FAILURE.
         */
        @JvmStatic
        @JvmOverloads
        @Throws(E2eeException::class)
        public fun load(
            store: SecurityStore,
            protector: KeyProtector,
            config: E2eeConfig = E2eeConfig.defaults(),
            clock: E2eeClock = E2eeClock.system(),
        ): E2ee {
            val rec = storeCall(store) { it.readIdentity() }
                ?: throw E2eeException(ErrorCategory.IDENTITY_NOT_INITIALIZED, "no identity in store")
            if (!ApplicationContext.isValid(rec.context) || !Wire.isAcceptableIdentityKeys(rec.x25519Public, rec.ed25519Public)) {
                throw E2eeException(ErrorCategory.IDENTITY_UNAVAILABLE, "identity record corrupt")
            }
            val plain = try {
                protector.unwrap(rec.protectedPrivateKeys, keyAad(rec.context, rec.x25519Public, rec.ed25519Public))
            } catch (e: KeyUnavailableException) {
                // The typed cause lets platform adapters (e.g. Android Keystore) report the precise reason (AND-04).
                throw if (e.permanent) E2eeException(ErrorCategory.IDENTITY_UNAVAILABLE, "private keys lost or invalid", e)
                else E2eeException(ErrorCategory.KEY_UNAVAILABLE, "key storage temporarily unavailable", e)
            }
            var xsk: ByteArray? = null
            var seed: ByteArray? = null
            try {
                if (plain.size != 65 || plain[0] != KEY_BLOB_VERSION) throw E2eeException(ErrorCategory.IDENTITY_UNAVAILABLE, "private key blob corrupt")
                val keys = try {
                    xsk = plain.copyOfRange(1, 33)
                    seed = plain.copyOfRange(33, 65)
                    Crypto.LocalKeys.fromPrivate(xsk, seed)
                } catch (e: Exception) {
                    throw E2eeException(ErrorCategory.IDENTITY_UNAVAILABLE, "private key blob corrupt")
                }
                if (!keys.x25519Public.contentEquals(rec.x25519Public) || !keys.ed25519Public.contentEquals(rec.ed25519Public)) {
                    throw E2eeException(ErrorCategory.IDENTITY_UNAVAILABLE, "private keys do not match public identity")
                }
                val ctx = ApplicationContext.of(rec.context)
                return E2ee(store, config, clock, keys, PublicIdentity.trusted(rec.x25519Public, rec.ed25519Public), ctx)
            } finally {
                // Best effort: the JVM may have made further copies (e.g. GC moves, provider internals).
                Crypto.zeroize(plain, xsk, seed)
            }
        }

        /**
         * Explicit reset: in ONE transaction disables (removes) every pairing, trust, replay, deferral
         * and clock record of the old identity, retires its keys and installs a new identity. Old peers
         * must pair again. Returns the relationships that were ACTIVE so the application can clean up
         * transport routes.
         */
        @JvmStatic
        @JvmOverloads
        @Throws(E2eeException::class)
        public fun reset(
            store: SecurityStore,
            protector: KeyProtector,
            context: ApplicationContext,
            config: E2eeConfig = E2eeConfig.defaults(),
            clock: E2eeClock = E2eeClock.system(),
        ): ResetResult {
            val n = generate(protector, context, clock)
            val revoked = storeCall(store) { t ->
                val all = t.listRelationships()
                val active = all.filter { it.state == RelationshipState.ACTIVE }.map { RelationshipId(it.relationshipId) }
                // Conflict points: concurrent pairing, acceptance or custody writes of the old identity
                // must not commit into the new identity's state under snapshot isolation.
                t.bumpVersion(PAIRING_VERSION_KEY.copyOf())
                t.bumpVersion(DEFERRAL_VERSION_KEY.copyOf())
                for (r in all) t.bumpVersion(relationshipVersionKey(r.relationshipId))
                t.clearAll()
                t.writeIdentity(n.record)
                t.writeClock(ClockRecord(clock.wallMillis(), 0, false))
                active
            }
            val e = E2ee(store, config, clock, n.keys, PublicIdentity.trusted(n.keys.x25519Public, n.keys.ed25519Public), context)
            return ResetResult(e, revoked)
        }
    }
}
