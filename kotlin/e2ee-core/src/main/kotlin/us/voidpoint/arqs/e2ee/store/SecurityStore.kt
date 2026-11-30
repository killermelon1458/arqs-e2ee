package us.voidpoint.arqs.e2ee.store

/**
 * Transaction-capable persistence for all security state of ONE local identity (§11).
 *
 * Contract for implementations:
 *  - [inTransaction] runs [TransactionBody.run] atomically: either every write commits durably
 *    before the method returns, or none does. If the body throws, all writes are rolled back and
 *    the exception propagates unchanged.
 *  - Isolation must be serializable for the records touched (a single writer lock is sufficient),
 *    or at least the replay key must be enforced unique at commit: a concurrent duplicate insert
 *    must fail with [ReplayConflictException] and roll back *all* writes of that transaction.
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

/** A unique replay key already exists; the whole transaction was rolled back. */
public class ReplayConflictException(message: String = "replay key already exists") :
    StoreException(Kind.UNAVAILABLE, message)
