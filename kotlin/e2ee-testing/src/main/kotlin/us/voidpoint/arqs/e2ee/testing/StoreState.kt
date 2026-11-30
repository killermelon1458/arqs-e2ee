package us.voidpoint.arqs.e2ee.testing

import us.voidpoint.arqs.e2ee.store.ClockRecord
import us.voidpoint.arqs.e2ee.store.DeferralRecord
import us.voidpoint.arqs.e2ee.store.IdentityRecord
import us.voidpoint.arqs.e2ee.store.InvitationRecord
import us.voidpoint.arqs.e2ee.store.RelationshipRecord
import us.voidpoint.arqs.e2ee.store.ReplayConflictException
import us.voidpoint.arqs.e2ee.store.ReplayRecord
import us.voidpoint.arqs.e2ee.store.RelationshipState
import us.voidpoint.arqs.e2ee.store.ResponderRecord
import us.voidpoint.arqs.e2ee.store.StoreTransaction

internal fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

internal fun replayKey(rel: ByteArray, sender: ByteArray, mid: ByteArray) = hex(rel) + "/" + hex(sender) + "/" + hex(mid)

/** TEST-ONLY whole-store state. Records are immutable, so a shallow map copy is a snapshot. */
public class StoreState {
    internal var identity: IdentityRecord? = null
    internal var clock: ClockRecord? = null
    internal val invitations = LinkedHashMap<String, InvitationRecord>()
    internal val responders = LinkedHashMap<String, ResponderRecord>()
    internal val relationships = LinkedHashMap<String, RelationshipRecord>()
    internal val replays = LinkedHashMap<String, ReplayRecord>()
    internal val deferrals = LinkedHashMap<String, DeferralRecord>()
    /** Application-owned rows (e.g. a test inbox) committed in the same transaction. */
    internal val app = LinkedHashMap<String, ByteArray>()
    /** Conflict-point version rows ([StoreTransaction.bumpVersion]); not persisted by [StateCodec]. */
    internal val versions = LinkedHashMap<String, Long>()

    internal fun copy(): StoreState = StoreState().also {
        it.identity = identity; it.clock = clock
        it.invitations.putAll(invitations); it.responders.putAll(responders)
        it.relationships.putAll(relationships); it.replays.putAll(replays); it.deferrals.putAll(deferrals)
        it.app.putAll(app); it.versions.putAll(versions)
    }

    internal fun clear() {
        identity = null; clock = null
        invitations.clear(); responders.clear(); relationships.clear(); replays.clear(); deferrals.clear()
    }

    /** Row keys of every security record (used to register the writes of clearAll). */
    internal fun allRowKeys(): List<String> = listOf("identity", "clock") +
        invitations.keys.map { "inv/$it" } + responders.keys.map { "resp/$it" } + relationships.keys.map { "rel/$it" } +
        replays.keys.map { "replay/$it" } + deferrals.keys.map { "def/$it" }

    /**
     * Commit-time constraint (defence in depth, like a partial unique index): at most one ACTIVE
     * relationship per peer identity ID.
     */
    internal fun checkConstraints() {
        val seen = HashSet<String>()
        for (r in relationships.values) {
            if (r.state == RelationshipState.ACTIVE && !seen.add(hex(r.peerIdentityId))) {
                throw IllegalStateException("constraint violated: two ACTIVE relationships with one peer")
            }
        }
    }

    public fun replayCount(): Int = replays.size
    public fun appData(key: String): ByteArray? = app[key]?.copyOf()
    public fun appKeys(prefix: String): List<String> = app.keys.filter { it.startsWith(prefix) }
}

/**
 * A transaction over a private working copy; every mutation is also recorded in a write log that is
 * replayed onto the committed state at commit time (so optimistic concurrent transactions merge).
 */
internal class LoggingTransaction(private val work: StoreState, private val faults: ((String) -> Unit)? = null) :
    StoreTransaction, AppDataTransaction {
    val log = ArrayList<(StoreState) -> Unit>()
    val insertedReplayKeys = ArrayList<String>()
    /** Row keys written by this transaction (for first-committer-wins conflict detection). */
    val writtenKeys = LinkedHashSet<String>()

    private fun op(name: String) { faults?.invoke(name) }
    private fun write(key: String, f: (StoreState) -> Unit) { f(work); log += f; writtenKeys += key }

    override fun readIdentity(): IdentityRecord? { op("readIdentity"); return work.identity }
    override fun writeIdentity(record: IdentityRecord) { op("writeIdentity"); write("identity") { it.identity = record } }
    override fun readClock(): ClockRecord? { op("readClock"); return work.clock }
    override fun writeClock(record: ClockRecord) { op("writeClock"); write("clock") { it.clock = record } }

    override fun readInvitation(invitationId: ByteArray): InvitationRecord? { op("readInvitation"); return work.invitations[hex(invitationId)] }
    override fun listInvitations(): List<InvitationRecord> { op("listInvitations"); return work.invitations.values.toList() }
    override fun writeInvitation(record: InvitationRecord) {
        op("writeInvitation"); val k = hex(record.invitationId); write("inv/$k") { it.invitations[k] = record }
    }

    override fun readResponder(invitationHash: ByteArray): ResponderRecord? { op("readResponder"); return work.responders[hex(invitationHash)] }
    override fun findResponderByCollisionIndex(initiatorIdentityId: ByteArray, context: String, invitationId: ByteArray): ResponderRecord? {
        op("findResponderByCollisionIndex")
        return work.responders.values.firstOrNull {
            it.initiatorIdentityId.contentEquals(initiatorIdentityId) && it.context == context && it.invitationId.contentEquals(invitationId)
        }
    }
    override fun listResponders(): List<ResponderRecord> { op("listResponders"); return work.responders.values.toList() }
    override fun writeResponder(record: ResponderRecord) {
        op("writeResponder")
        val clash = findResponderByCollisionIndex(record.initiatorIdentityId, record.context, record.invitationId)
        if (clash != null && !clash.invitationHash.contentEquals(record.invitationHash)) {
            throw IllegalStateException("collision index uniqueness violated")
        }
        val k = hex(record.invitationHash); write("resp/$k") { it.responders[k] = record }
    }

    override fun readRelationship(relationshipId: ByteArray): RelationshipRecord? { op("readRelationship"); return work.relationships[hex(relationshipId)] }
    override fun listRelationships(): List<RelationshipRecord> { op("listRelationships"); return work.relationships.values.toList() }
    override fun writeRelationship(record: RelationshipRecord) {
        op("writeRelationship"); val k = hex(record.relationshipId); write("rel/$k") { it.relationships[k] = record }
    }

    override fun readReplay(relationshipId: ByteArray, senderIdentityId: ByteArray, messageId: ByteArray): ReplayRecord? {
        op("readReplay"); return work.replays[replayKey(relationshipId, senderIdentityId, messageId)]
    }
    override fun insertReplay(record: ReplayRecord) {
        op("insertReplay")
        val k = replayKey(record.relationshipId, record.senderIdentityId, record.messageId)
        if (work.replays.containsKey(k)) throw ReplayConflictException()
        insertedReplayKeys += k
        write("replay/$k") { it.replays[k] = record }
    }
    override fun countReplays(): Long { op("countReplays"); return work.replays.size.toLong() }

    override fun listDeferrals(): List<DeferralRecord> { op("listDeferrals"); return work.deferrals.values.toList() }
    override fun writeDeferral(record: DeferralRecord) { op("writeDeferral"); val k = hex(record.digest); write("def/$k") { it.deferrals[k] = record } }
    override fun deleteDeferral(digest: ByteArray) { op("deleteDeferral"); val k = hex(digest); write("def/$k") { it.deferrals.remove(k) } }

    override fun clearAll() {
        op("clearAll")
        val keys = work.allRowKeys()
        write("identity") { it.clear() }
        writtenKeys += keys
    }

    override fun bumpVersion(key: ByteArray) {
        op("bumpVersion")
        require(key.size in 1..64) { "version key length" }
        val k = hex(key)
        write("ver/$k") { it.versions[k] = (it.versions[k] ?: 0L) + 1 }
    }

    override fun putAppData(key: String, value: ByteArray) { val v = value.copyOf(); write("app/$key") { it.app[key] = v } }
    override fun getAppData(key: String): ByteArray? = work.app[key]?.copyOf()
}

/**
 * TEST-ONLY: lets test applications write their own rows inside the security-store transaction,
 * modelling an application inbox that shares the database transaction (§9).
 */
public interface AppDataTransaction {
    public fun putAppData(key: String, value: ByteArray)
    public fun getAppData(key: String): ByteArray?
}
