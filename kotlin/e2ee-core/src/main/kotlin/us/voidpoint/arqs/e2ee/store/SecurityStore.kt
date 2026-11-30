package us.voidpoint.arqs.e2ee.store

/**
 * Transaction-capable persistence for all security state of ONE local identity (§11).
 *
 * Contract for implementations:
 *  - [inTransaction] runs [TransactionBody.run] atomically: either every write commits durably
 *    before the method returns, or none does. If the body throws, all writes are rolled back and
 *    the exception propagates unchanged.
 *  - Isolation. One of:
 *     (a) SERIALIZABLE transactions, e.g. a single writer lock held for the whole transaction, or
 *         SQLite with BEGIN IMMEDIATE/EXCLUSIVE (serialized writers). This is the simplest
 *         conforming choice and needs nothing else; [StoreTransaction.bumpVersion] may stay a no-op.
 *     (b) SNAPSHOT isolation with first-committer-wins write-write conflict detection on EVERY
 *         record written by the transaction, including the version rows written by
 *         [StoreTransaction.bumpVersion] (which must then be a real row write). A transaction that
 *         loses a write-write conflict must roll back completely and throw
 *         [TransactionConflictException] (or [ReplayConflictException] for a replay-key clash).
 *    The engine writes explicit conflict points ([StoreTransaction.bumpVersion]) so that the
 *    revocation recheck in acceptance, single-use invitation consumption and the at-most-one-ACTIVE-
 *    relationship-per-peer rule hold under (b). Weaker isolation (e.g. read committed, or only a
 *    unique replay index) does NOT conform: it lets a committed revocation be ignored by a
 *    concurrent acceptance, a single-use invitation be consumed twice, or two ACTIVE relationships
 *    with one peer be created (review KR-R1/R2, findings K-19).
 *  - The replay key (relationship ID, sender identity ID, message ID) must be unique: a duplicate
 *    insert (now or at commit) fails with [ReplayConflictException] and rolls back every write of
 *    that transaction.
 *  - Stores SHOULD additionally enforce "at most one ACTIVE relationship per peer identity ID" as a
 *    commit-time constraint (e.g. a partial unique index), as defence in depth.
 *  - Failures to reach durable storage throw [StoreException] (never silently fall back to an
 *    in-memory store).
 *  - The application MAY run its own writes (inbox, business state) inside the same transaction,
 *    e.g. from an [us.voidpoint.arqs.e2ee.AcceptanceHandler]; that is how the §9 single-transaction
 *    acceptance requirement is met.
 * Calls block; do not invoke on a UI thread.
 */
public interface SecurityStore {
    @Throws(StoreException::class)
    public fun <T> inTransaction(body: TransactionBody<T>): T
}

public fun interface TransactionBody<T> {
    @Throws(Exception::class)
    public fun run(tx: StoreTransaction): T
}

/** Operations available inside one transaction. Keys are compared by exact bytes. */
public interface StoreTransaction {
    public fun readIdentity(): IdentityRecord?
    public fun writeIdentity(record: IdentityRecord)

    public fun readClock(): ClockRecord?
    public fun writeClock(record: ClockRecord)

    public fun readInvitation(invitationId: ByteArray): InvitationRecord?
    public fun listInvitations(): List<InvitationRecord>
    public fun writeInvitation(record: InvitationRecord)

    public fun readResponder(invitationHash: ByteArray): ResponderRecord?
    /** Unique collision index (initiator identity ID, context, invitation ID). */
    public fun findResponderByCollisionIndex(initiatorIdentityId: ByteArray, context: String, invitationId: ByteArray): ResponderRecord?
    public fun listResponders(): List<ResponderRecord>
    /** Writes/overwrites by invitation hash; must maintain the collision index. */
    public fun writeResponder(record: ResponderRecord)

    public fun readRelationship(relationshipId: ByteArray): RelationshipRecord?
    public fun listRelationships(): List<RelationshipRecord>
    public fun writeRelationship(record: RelationshipRecord)

    public fun readReplay(relationshipId: ByteArray, senderIdentityId: ByteArray, messageId: ByteArray): ReplayRecord?
    /** Inserts; throws [ReplayConflictException] if the key already exists (now or at commit). */
    @Throws(StoreException::class)
    public fun insertReplay(record: ReplayRecord)
    /** Number of replay records (used for storage-budget diagnostics only). */
    public fun countReplays(): Long

    public fun listDeferrals(): List<DeferralRecord>
    public fun writeDeferral(record: DeferralRecord)
    public fun deleteDeferral(digest: ByteArray)

    /**
     * Explicit identity reset only: removes every record of the old identity (after the engine has
     * revoked/cancelled them in the same transaction).
     */
    public fun clearAll()

    /**
     * Conflict point (see [SecurityStore] isolation option (b)). Writes the version row named by
     * [key] (opaque bytes, at most 64; create it if absent, e.g. `version = version + 1`), so that two
     * concurrent transactions bumping the same key conflict under snapshot isolation. The engine
     * bumps `"pairing"` in every pairing/invitation state transition, `"rel" || relationship ID` in
     * every acceptance and revocation of that relationship, and `"deferral"` in deferral custody
     * writes. The version value itself is never read by the engine.
     *
     * The default implementation does nothing, which is correct ONLY for stores whose transactions
     * are serializable (isolation option (a)). Snapshot-isolation stores MUST override it.
     */
    @Throws(StoreException::class)
    public fun bumpVersion(key: ByteArray) {}
}

/** Storage failure. [kind] distinguishes transient unavailability from corruption/exhaustion. */
public open class StoreException @JvmOverloads constructor(
    public val kind: Kind,
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause) {
    public enum class Kind {
        /** Temporarily unavailable or busy: retry with backoff. */
        UNAVAILABLE,
        /** Persisted state is unreadable or inconsistent: do not regenerate keys or trust. */
        CORRUPT,
        /** Quota/space exhausted: fail acceptance, never discard replay records. */
        EXHAUSTED,
    }
}

/**
 * The transaction lost a write-write conflict with a concurrently committed transaction (snapshot
 * isolation, first committer wins) and was rolled back completely. The engine re-runs the whole
 * operation (bounded) in a fresh transaction; callers that still see it may retry.
 */
public open class TransactionConflictException @JvmOverloads constructor(
    message: String = "concurrent transaction conflict",
    cause: Throwable? = null,
) : StoreException(Kind.UNAVAILABLE, message, cause)

/** A unique replay key already exists; the whole transaction was rolled back. */
public class ReplayConflictException(message: String = "replay key already exists") :
    StoreException(Kind.UNAVAILABLE, message)
