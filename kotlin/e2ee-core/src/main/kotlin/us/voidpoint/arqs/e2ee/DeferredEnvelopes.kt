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
 *  - deferral clock (§8.2 rule 7, Draft Revision 5): each entry stores a monotonic anchor at first
 *    receipt. Its residence ends when same-domain monotonic time shows the original holding period
 *    has elapsed, or when the wall clock is usable (reported reliable, no unacknowledged clock
 *    failure, not below the high-water mark or the first receipt) and has reached the deadline. An
 *    unusable wall clock is ignored; monotonic readings from another domain (a restart) are never
 *    compared; with neither kind of evidence the entry ends at once (bounded recovery);
 *  - entries become terminal markers at the deadline, on clock uncertainty, or once none of their
 *    invitations is pending; a marker blocks re-deferral of the same ciphertext until its last
 *    associated invitation ends, after which it is removed;
 *  - after pairing completion, [reprocess] re-opens entries from the start; an entry is removed only
 *    once it reprocessed to a terminal outcome (ACCEPTED/DUPLICATE: deleted; PERMANENT_REJECT:
 *    terminal marker) or its deadline passed. TRANSIENT and IDENTITY_UNAVAILABLE entries stay in
 *    custody for a later [reprocess] (review KR-R7). An entry still unverifiable after a complete
 *    revalidation stays only while one of its own associated invitations is PENDING; otherwise it
 *    is permanently rejected at once (Rev 4 §8.2, PY-F08 case 3);
 *  - [offer] only admits envelopes whose PAIRING_DEFERRED result was issued by this engine's
 *    `open()` for exactly those bytes (review KR-R3).
 *
 * Carrier obligation: take custody ([offer] returned STORED or ALREADY_STORED) before releasing the
 * transport copy; emit no receipt or failure response for deferred input.
 */
public class DeferredEnvelopes private constructor(
    private val engine: E2ee,
    private val store: SecurityStore,
    private val config: E2eeConfig,
    private val clock: E2eeClock,
) {
    public enum class Decision { STORED, ALREADY_STORED, REJECTED_EXPIRED, REJECTED_QUOTA, NOT_DEFERRABLE }

    private enum class Decision2 { SKIP, RETRY, KEEP, REJECTED }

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
        E2ee.withConflictRetry(store) { t -> engine.verifyIdentityInTx(t); body(t) }
    } catch (e: E2eeException) {
        throw e
    } catch (e: StoreException) {
        throw E2ee.mapStore(e)
    } catch (e: RuntimeException) {
        throw E2eeException(ErrorCategory.STORAGE_FAILURE, "storage operation failed", e)
    }

    /**
     * Takes durable custody of [envelope] if [openResult] is the PAIRING_DEFERRED result that this
     * engine's `open()` returned for exactly these envelope bytes, and quotas allow. Any other result
     * (a different status, a result for different bytes, from another engine instance, or not
     * produced by `open` at all) yields NOT_DEFERRABLE. Admission is re-evaluated against the current
     * state. Atomic: when this returns STORED/ALREADY_STORED the entry is committed.
     */
    @Throws(E2eeException::class)
    public fun offer(envelope: ByteArray, openResult: OpenResult): Decision {
        if (openResult.status != OpenResult.Status.PAIRING_DEFERRED) return Decision.NOT_DEFERRABLE
        val bytes = envelope.copyOf()
        val digest = Wire.sha256(bytes)
        if (!engine.isIssuedDeferral(openResult, digest)) return Decision.NOT_DEFERRABLE
        return tx { t ->
            val a = admit(t, bytes, digest)
            if (a.decision == Decision.STORED) {
                // Conflict point: concurrent admissions cannot both pass the quota check (snapshot isolation).
                t.bumpVersion(E2ee.deferralVersionKey())
                val now = a.time!!.now
                val mono = a.time.mono
                val deadline = try { Math.addExact(now, config.maxDeferralMillis) } catch (e: ArithmeticException) { Long.MAX_VALUE }
                t.writeDeferral(DeferralRecord(digest, bytes, bytes.size.toLong(), now, deadline, a.eligible, false,
                    mono?.domain, mono?.nanos ?: 0L))
            }
            a.decision
        }
    }

    internal class Admission(val decision: Decision, val eligible: List<ByteArray>, val time: E2ee.DeferralTime? = null)

    /**
     * Admission decision for [bytes] inside transaction [t], after applying deadlines and
     * invitation-state changes: STORED means "may be stored now" (eligible = the PENDING,
     * unexpired invitations at this receipt); ALREADY_STORED returns the entry's original
     * eligibility; a terminal marker, unreliable clock or exhausted quota rejects. Shared by
     * [offer] and by [E2ee.open] (Rev 3: bounded capacity is checked before reporting deferral).
     */
    @JvmSynthetic
    internal fun admit(t: StoreTransaction, bytes: ByteArray, digest: ByteArray): Admission {
        val time = sweepInTx(t, emptySet()).second
        val all = t.listDeferrals()
        val pending = time.pending ?: return Admission(Decision.REJECTED_EXPIRED, emptyList())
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
        return Admission(Decision.STORED, pending, time)
    }

    /** Non-terminal stored entries (after applying deadlines and invitation-state changes). */
    @Throws(E2eeException::class)
    public fun entries(): List<Entry> = tx { t ->
        sweepInTx(t, emptySet())
        t.listDeferrals().filter { !it.terminal }.map(::Entry)
    }

    /** Number of records (entries + terminal markers) counted against the quota. */
    @Throws(E2eeException::class)
    public fun quotaUsage(): Int = tx { t -> t.listDeferrals().size }

    /** Applies deadlines/terminal transitions; returns the number of records changed or removed. */
    @Throws(E2eeException::class)
    public fun sweep(): Int = tx { t -> sweepInTx(t, emptySet()).first }

    /**
     * Re-opens every stored entry from the beginning (call after pairing completion or another
     * eligible retry event). VERIFIED entries go through [E2ee.acceptVerified] with [handler];
     * ACCEPTED/DUPLICATE and permanent rejections release the entry (rejections leave a terminal
     * marker). TRANSIENT and IDENTITY_UNAVAILABLE entries remain in custody until a later reprocess
     * reaches a terminal outcome or their deadline passes; the final sweep never removes them
     * otherwise (KR-R7). A still-deferred entry is kept only while one of its own associated
     * invitations is PENDING, and is otherwise reported and recorded as PERMANENT_REJECT.
     */
    @Throws(E2eeException::class)
    public fun reprocess(handler: AcceptanceHandler): List<Reprocessed> {
        // Apply residence ends first: an entry whose holding period is over is never re-opened (rule 7).
        val list = tx { t -> sweepInTx(t, emptySet()); t.listDeferrals().filter { !it.terminal } }
        val out = ArrayList<Reprocessed>()
        val retained = HashSet<Digest32>()
        for (r in list) {
            val bytes = r.ciphertext ?: continue
            val relId = engine.innerRelationshipId(bytes)
            var attempt = 0
            while (true) {
                val opened = engine.open(bytes)
                var (outcome, category) = when (opened.status) {
                    OpenResult.Status.VERIFIED -> {
                        val a = engine.acceptVerified(opened.verifiedMessage!!, handler)
                        a.outcome to a.category
                    }
                    else -> opened.outcome!! to opened.category
                }
                if (outcome == ReceiveOutcome.ACCEPTED || outcome == ReceiveOutcome.DUPLICATE) {
                    tx { t -> t.bumpVersion(E2ee.deferralVersionKey()); t.deleteDeferral(r.digest) }
                } else if (outcome == ReceiveOutcome.PAIRING_DEFERRED || outcome == ReceiveOutcome.PERMANENT_REJECT) {
                    // Decide and record in ONE transaction, against current state (PR4-08, KR4-04):
                    //  - the entry must still be the one snapshotted (a concurrent new period under
                    //    §8.2 rule 6, or a release, is never overwritten);
                    //  - if the envelope's relationship was established after open() classified it,
                    //    the classification is stale: re-open once instead of rejecting;
                    //  - a still-unverifiable entry stays only while one of ITS OWN invitations is
                    //    PENDING; an unrelated pending invitation never extends it (§8.2 rule 5).
                    val stillDeferred = outcome == ReceiveOutcome.PAIRING_DEFERRED
                    val d = tx { t ->
                        val cur = t.listDeferrals().firstOrNull { it.digest.contentEquals(r.digest) }
                        when {
                            cur == null || cur.terminal || cur.firstReceiptMillis != r.firstReceiptMillis -> Decision2.SKIP
                            attempt == 0 && relId != null && t.readRelationship(relId) != null -> Decision2.RETRY
                            stillDeferred && engine.pendingInvitationIds(t)
                                ?.any { p -> r.eligibleInvitationIds.any { it.contentEquals(p) } } == true -> Decision2.KEEP
                            else -> {
                                t.bumpVersion(E2ee.deferralVersionKey()); t.writeDeferral(r.asTerminalMarker())
                                Decision2.REJECTED
                            }
                        }
                    }
                    when (d) {
                        Decision2.RETRY -> { attempt++; continue }
                        Decision2.KEEP -> retained += Digest32(r.digest)
                        Decision2.REJECTED -> if (stillDeferred) {
                            outcome = ReceiveOutcome.PERMANENT_REJECT; category = ErrorCategory.UNKNOWN_PEER
                        }
                        Decision2.SKIP -> Unit
                    }
                } else {
                    retained += Digest32(r.digest)
                }
                out += Reprocessed(Digest32(r.digest), outcome, category)
                break
            }
        }
        tx { t -> sweepInTx(t, retained) }
        return out
    }

    /**
     * End of residence under §8.2 rule 7 for a non-terminal entry, given one clock sample. The
     * holding period is the entry's own (deadline − first receipt), so configuration changes never
     * extend it.
     */
    private fun residenceEnded(r: DeferralRecord, time: E2ee.DeferralTime): Boolean {
        val periodMillis = r.deadlineMillis - r.firstReceiptMillis
        val periodNanos = if (periodMillis < 0) 0L
        else try { Math.multiplyExact(periodMillis, 1_000_000L) } catch (e: ArithmeticException) { Long.MAX_VALUE }
        val mono = time.mono
        val sameDomain = r.monotonicDomain != null && mono != null && mono.domain == r.monotonicDomain &&
            mono.nanos >= r.monotonicReceiptNanos
        if (sameDomain && mono!!.nanos - r.monotonicReceiptNanos >= periodNanos) return true
        val wallUsable = time.wallUsable && time.now >= r.firstReceiptMillis
        if (wallUsable && time.now >= r.deadlineMillis) return true
        // Neither clock can establish the remaining lifetime: bounded recovery, discard now.
        return !sameDomain && !wallUsable
    }

    /**
     * Applies residence ends (§8.2 rule 7) and invitation-state changes; returns (records changed,
     * the clock sample used). A non-terminal entry tied to a CONSUMED invitation is awaiting
     * reprocess, and an entry in [retained] (reprocessed in this call to a non-terminal outcome)
     * still needs custody: both end only when their residence ends, never because of invitation
     * state or of clock uncertainty alone. Other entries also end on clock uncertainty (including a
     * wall clock below their first receipt) or once none of their invitations is pending.
     */
    private fun sweepInTx(t: StoreTransaction, retained: Set<Digest32>): Pair<Int, E2ee.DeferralTime> {
        val time = engine.deferralTime(t)
        val now = time.now
        val pendingIds = time.pending?.map { Digest32(it) }?.toSet()
        val consumed = t.listInvitations().filter { it.state == InvitationState.CONSUMED }.map { Digest32(it.invitationId) }.toSet()
        var changed = 0
        for (r in t.listDeferrals()) {
            val ids = r.eligibleInvitationIds.map(::Digest32)
            val anyPending = pendingIds != null && ids.any { it in pendingIds }
            if (!r.terminal) {
                val custodyNeeded = Digest32(r.digest) in retained || ids.any { it in consumed }
                val expire = residenceEnded(r, time) ||
                    (!custodyNeeded && (pendingIds == null || now < r.firstReceiptMillis || !anyPending))
                if (expire) {
                    if (anyPending) t.writeDeferral(r.asTerminalMarker()) else t.deleteDeferral(r.digest)
                    changed++
                }
            } else if (!anyPending) {
                t.deleteDeferral(r.digest)
                changed++
            }
        }
        if (changed > 0) t.bumpVersion(E2ee.deferralVersionKey())
        return changed to time
    }

    internal companion object {
        @JvmSynthetic
        internal fun create(engine: E2ee, store: SecurityStore, config: E2eeConfig, clock: E2eeClock): DeferredEnvelopes =
            DeferredEnvelopes(engine, store, config, clock)
    }
}
