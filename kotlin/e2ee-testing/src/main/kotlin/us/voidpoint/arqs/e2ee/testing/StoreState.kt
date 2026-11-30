package us.voidpoint.arqs.e2ee.testing

import us.voidpoint.arqs.e2ee.store.ClockRecord
import us.voidpoint.arqs.e2ee.store.DeferralRecord
import us.voidpoint.arqs.e2ee.store.IdentityRecord
import us.voidpoint.arqs.e2ee.store.InvitationRecord
import us.voidpoint.arqs.e2ee.store.RelationshipRecord
import us.voidpoint.arqs.e2ee.store.ReplayConflictException
import us.voidpoint.arqs.e2ee.store.ReplayRecord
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

    internal fun copy(): StoreState = StoreState().also {
        it.identity = identity; it.clock = clock
        it.invitations.putAll(invitations); it.responders.putAll(responders)
        it.relationships.putAll(relationships); it.replays.putAll(replays); it.deferrals.putAll(deferrals)
        it.app.putAll(app)
    }

    internal fun clear() {
        identity = null; clock = null
        invitations.clear(); responders.clear(); relationships.clear(); replays.clear(); deferrals.clear()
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

    private fun op(name: String) { faults?.invoke(name) }
    private fun write(f: (StoreState) -> Unit) { f(work); log += f }

    override fun readIdentity(): IdentityRecord? { op("readIdentity"); return work.identity }
    override fun writeIdentity(record: IdentityRecord) { op("writeIdentity"); write { it.identity = record } }
    override fun readClock(): ClockRecord? { op("readClock"); return work.clock }
    override fun writeClock(record: ClockRecord) { op("writeClock"); write { it.clock = record } }

    override fun readInvitation(invitationId: ByteArray): InvitationRecord? { op("readInvitation"); return work.invitations[hex(invitationId)] }
    override fun listInvitations(): List<InvitationRecord> { op("listInvitations"); return work.invitations.values.toList() }
    override fun writeInvitation(record: InvitationRecord) {
        op("writeInvitation"); val k = hex(record.invitationId); write { it.invitations[k] = record }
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
        val k = hex(record.invitationHash); write { it.responders[k] = record }
    }

    override fun readRelationship(relationshipId: ByteArray): RelationshipRecord? { op("readRelationship"); return work.relationships[hex(relationshipId)] }
    override fun listRelationships(): List<RelationshipRecord> { op("listRelationships"); return work.relationships.values.toList() }
    override fun writeRelationship(record: RelationshipRecord) {
        op("writeRelationship"); val k = hex(record.relationshipId); write { it.relationships[k] = record }
    }

    override fun readReplay(relationshipId: ByteArray, senderIdentityId: ByteArray, messageId: ByteArray): ReplayRecord? {
        op("readReplay"); return work.replays[replayKey(relationshipId, senderIdentityId, messageId)]
    }
    override fun insertReplay(record: ReplayRecord) {
        op("insertReplay")
        val k = replayKey(record.relationshipId, record.senderIdentityId, record.messageId)
        if (work.replays.containsKey(k)) throw ReplayConflictException()
        insertedReplayKeys += k
        write { it.replays[k] = record }
    }
    override fun countReplays(): Long { op("countReplays"); return work.replays.size.toLong() }

    override fun listDeferrals(): List<DeferralRecord> { op("listDeferrals"); return work.deferrals.values.toList() }
    override fun writeDeferral(record: DeferralRecord) { op("writeDeferral"); val k = hex(record.digest); write { it.deferrals[k] = record } }
    override fun deleteDeferral(digest: ByteArray) { op("deleteDeferral"); val k = hex(digest); write { it.deferrals.remove(k) } }

    override fun clearAll() { op("clearAll"); write { it.clear() } }

    override fun putAppData(key: String, value: ByteArray) { val v = value.copyOf(); write { it.app[key] = v } }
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
