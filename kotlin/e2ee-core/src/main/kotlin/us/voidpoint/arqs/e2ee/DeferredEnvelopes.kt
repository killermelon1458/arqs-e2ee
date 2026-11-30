package us.voidpoint.arqs.e2ee

import us.voidpoint.arqs.e2ee.internal.Wire
import us.voidpoint.arqs.e2ee.store.DeferralRecord
import us.voidpoint.arqs.e2ee.store.InvitationState
import us.voidpoint.arqs.e2ee.store.SecurityStore
import us.voidpoint.arqs.e2ee.store.StoreException
import us.voidpoint.arqs.e2ee.store.StoreTransaction

/**
 * Reusable bounded custody for PAIRING_DEFERRED envelopes (PROTOCOL_V1.md §8.2), persisted in the
 * identity's [SecurityStore] so limits hold across restarts. Deferred entries are *unverified
 * ciphertext only*: nothing here grants trust or produces plaintext.
 *
 * Rules implemented:
 *  - quotas by entry count (terminal markers included) and stored bytes; a full quota rejects new
 *    input instead of evicting a still-needed marker;
 *  - exact-ciphertext deduplication by SHA-256 plus full byte comparison (collision-safe); a retry
 *    never resets the first-receipt deadline;
 *  - each entry remembers the PENDING invitations eligible at first receipt; later invitations do
 *    not extend it; the deadline is first receipt + [E2eeConfig.maxDeferralMillis];
 *  - entries become terminal markers at the deadline, on clock uncertainty, or once none of their
 *    invitations is pending; a marker blocks re-deferral of the same ciphertext until its last
 *    associated invitation ends, after which it is removed;
 *  - after pairing completion, [reprocess] re-opens entries from the start *before* entries tied to
 *    a consumed invitation are dropped.
 *
 * Carrier obligation: take custody ([offer] returned STORED or ALREADY_STORED) before releasing the
 * transport copy; emit no receipt or failure response for deferred input.
 */
public class DeferredEnvelopes internal constructor(
    private val engine: E2ee,
    private val store: SecurityStore,
    private val config: E2eeConfig,
    private val clock: E2eeClock,
) {
    public enum class Decision { STORED, ALREADY_STORED, REJECTED_EXPIRED, REJECTED_QUOTA, NOT_DEFERRABLE }

    /** Read-only view of a stored (non-terminal) deferred envelope. */
    public class Entry internal constructor(r: DeferralRecord) {
        private val bytes: ByteArray = r.ciphertext ?: ByteArray(0)
        public val digest: Digest32 = Digest32(r.digest)
        public val firstReceiptMillis: Long = r.firstReceiptMillis
        public val deadlineMillis: Long = r.deadlineMillis
        public val eligibleInvitations: List<InvitationId> = r.eligibleInvitationIds.map(::InvitationId)
        public fun envelopeBytes(): ByteArray = bytes.copyOf()
    }

    /** Outcome of reprocessing one entry. */
    public class Reprocessed internal constructor(public val digest: Digest32, public val outcome: ReceiveOutcome, public val category: ErrorCategory?)

    private fun <T> tx(body: (StoreTransaction) -> T): T = try {
        store.inTransaction { t -> engine.verifyIdentityInTx(t); body(t) }
    } catch (e: E2eeException) {
        throw e
    } catch (e: StoreException) {
        throw E2ee.mapStore(e)
    } catch (e: RuntimeException) {
        throw E2eeException(ErrorCategory.STORAGE_FAILURE, "storage operation failed", e)
    }

    /**
     * Takes durable custody of [envelope] if [openResult] (from `open(envelope)`) is PAIRING_DEFERRED
     * and quotas allow. Atomic: when this returns STORED/ALREADY_STORED the entry is committed.
     */
    @Throws(E2eeException::class)
    public fun offer(envelope: ByteArray, openResult: OpenResult): Decision {
        if (openResult.status != OpenResult.Status.PAIRING_DEFERRED) return Decision.NOT_DEFERRABLE
        val bytes = envelope.copyOf()
        val digest = Wire.sha256(bytes)
        return tx { t ->
            val now = clock.wallMillis()
            val a = admit(t, bytes, digest, now)
            if (a.decision == Decision.STORED) {
                val deadline = try { Math.addExact(now, config.maxDeferralMillis) } catch (e: ArithmeticException) { Long.MAX_VALUE }
                t.writeDeferral(DeferralRecord(digest, bytes, bytes.size.toLong(), now, deadline, a.eligible, false))
            }
            a.decision
        }
    }

    internal class Admission(val decision: Decision, val eligible: List<ByteArray>)

    /**
     * Admission decision for [bytes] inside transaction [t], after applying deadlines and
     * invitation-state changes: STORED means "may be stored now" (eligible = the PENDING,
     * unexpired invitations at this receipt); ALREADY_STORED returns the entry's original
     * eligibility; a terminal marker, unreliable clock or exhausted quota rejects. Shared by
     * [offer] and by [E2ee.open] (Rev 3: bounded capacity is checked before reporting deferral).
     */
    internal fun admit(t: StoreTransaction, bytes: ByteArray, digest: ByteArray, now: Long): Admission {
        sweepInTx(t, now, reprocessed = false)
        val all = t.listDeferrals()
        val pending = engine.pendingInvitationIds(t) ?: return Admission(Decision.REJECTED_EXPIRED, emptyList())
        val existing = all.firstOrNull { it.digest.contentEquals(digest) }
        if (existing != null) {
            return when {
                existing.terminal -> Admission(Decision.REJECTED_EXPIRED, emptyList())
                existing.ciphertext?.contentEquals(bytes) != true ->
                    Admission(Decision.REJECTED_QUOTA, emptyList()) // SHA-256 collision: never treat as equal
                // still unverifiable after every associated invitation ended: no longer deferrable
                existing.eligibleInvitationIds.none { e -> pending.any { it.contentEquals(e) } } ->
                    Admission(Decision.NOT_DEFERRABLE, emptyList())
                else -> Admission(Decision.ALREADY_STORED, existing.eligibleInvitationIds)
            }
        }
        if (pending.isEmpty()) return Admission(Decision.NOT_DEFERRABLE, emptyList())
        if (all.size >= config.maxDeferredEntries) return Admission(Decision.REJECTED_QUOTA, emptyList())
        val used = all.sumOf { it.sizeBytes }
        if (used + bytes.size > config.maxDeferredBytes) return Admission(Decision.REJECTED_QUOTA, emptyList())
        return Admission(Decision.STORED, pending)
    }

    /** Non-terminal stored entries (after applying deadlines and invitation-state changes). */
    @Throws(E2eeException::class)
    public fun entries(): List<Entry> = tx { t ->
        sweepInTx(t, clock.wallMillis(), reprocessed = false)
        t.listDeferrals().filter { !it.terminal }.map(::Entry)
    }

    /** Number of records (entries + terminal markers) counted against the quota. */
    @Throws(E2eeException::class)
    public fun quotaUsage(): Int = tx { t -> t.listDeferrals().size }

    /** Applies deadlines/terminal transitions; returns the number of records changed or removed. */
    @Throws(E2eeException::class)
    public fun sweep(): Int = tx { t -> sweepInTx(t, clock.wallMillis(), reprocessed = false) }

    /**
     * Re-opens every stored entry from the beginning (call after pairing completion or another
     * eligible retry event). VERIFIED entries go through [E2ee.acceptVerified] with [handler];
     * ACCEPTED/DUPLICATE and permanent rejections release the entry (rejections leave a terminal
     * marker); still-deferred or transient entries remain. Then entries tied only to consumed
     * invitations that are still unverifiable are rejected.
     */
    @Throws(E2eeException::class)
    public fun reprocess(handler: AcceptanceHandler): List<Reprocessed> {
        val list = tx { t -> t.listDeferrals().filter { !it.terminal } }
        val out = ArrayList<Reprocessed>()
        for (r in list) {
            val bytes = r.ciphertext ?: continue
            val opened = engine.open(bytes)
            val (outcome, category) = when (opened.status) {
                OpenResult.Status.VERIFIED -> {
                    val a = engine.acceptVerified(opened.verifiedMessage!!, handler)
                    a.outcome to a.category
                }
                else -> opened.outcome!! to opened.category
            }
            when (outcome) {
                ReceiveOutcome.ACCEPTED, ReceiveOutcome.DUPLICATE -> tx { t -> t.deleteDeferral(r.digest) }
                ReceiveOutcome.PERMANENT_REJECT -> tx { t -> t.writeDeferral(r.asTerminalMarker()) }
                else -> Unit
            }
            out += Reprocessed(Digest32(r.digest), outcome, category)
        }
        tx { t -> sweepInTx(t, clock.wallMillis(), reprocessed = true) }
        return out
    }

    private fun sweepInTx(t: StoreTransaction, now: Long, reprocessed: Boolean): Int {
        val pendingIds = engine.pendingInvitationIds(t)?.map { Digest32(it) }?.toSet()
        val consumed = if (reprocessed) emptySet() else
            t.listInvitations().filter { it.state == InvitationState.CONSUMED }.map { Digest32(it.invitationId) }.toSet()
        var changed = 0
        for (r in t.listDeferrals()) {
            val ids = r.eligibleInvitationIds.map(::Digest32)
            val anyPending = pendingIds != null && ids.any { it in pendingIds }
            if (!r.terminal) {
                val awaitingReprocess = ids.any { it in consumed }
                val expire = pendingIds == null || now >= r.deadlineMillis || now < r.firstReceiptMillis ||
                    (!anyPending && !awaitingReprocess)
                if (expire) {
                    if (anyPending) t.writeDeferral(r.asTerminalMarker()) else t.deleteDeferral(r.digest)
                    changed++
                }
            } else if (!anyPending) {
                t.deleteDeferral(r.digest)
                changed++
            }
        }
        return changed
    }
}
