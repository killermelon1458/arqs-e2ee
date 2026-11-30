package us.voidpoint.arqs.e2ee.testing

import us.voidpoint.arqs.e2ee.store.ReplayConflictException
import us.voidpoint.arqs.e2ee.store.SecurityStore
import us.voidpoint.arqs.e2ee.store.TransactionBody
import us.voidpoint.arqs.e2ee.store.TransactionConflictException
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * TEST-ONLY volatile store. Must be selected explicitly; never a production fallback. Both modes
 * conform to the [SecurityStore] isolation contract and enforce "at most one ACTIVE relationship per
 * peer" at commit (defence in depth).
 *
 * [Isolation.SERIALIZED] holds one lock for the whole transaction (contract option (a)).
 * [Isolation.OPTIMISTIC] is SNAPSHOT isolation with first-committer-wins (contract option (b)):
 * transactions run concurrently on snapshots; at commit, a replay key inserted concurrently throws
 * [ReplayConflictException], and any other row written by this transaction (including
 * `bumpVersion` conflict-point rows) that another transaction committed after this snapshot throws
 * [TransactionConflictException]. Either way nothing of the losing transaction is applied.
 */
public class InMemorySecurityStore @JvmOverloads constructor(private val isolation: Isolation = Isolation.SERIALIZED) : SecurityStore {
    public enum class Isolation { SERIALIZED, OPTIMISTIC }

    private val txLock = ReentrantLock(true)
    private val commitLock = ReentrantLock()
    @Volatile private var committed = StoreState()
    /** Commit sequence number, and per row key the sequence number of its last committed write. */
    private var seq = 0L
    private val rowSeq = HashMap<String, Long>()

    /**
     * TEST-ONLY negative control: when false, OPTIMISTIC ignores conflicts on `bumpVersion` rows,
     * i.e. models a snapshot store that does not implement the engine's conflict points.
     */
    @Volatile public var honourVersionConflicts: Boolean = true

    /** Snapshot of the committed state (for assertions). */
    public fun snapshot(): StoreState = commitLock.withLock { committed.copy() }

    /** Replaces the committed state, e.g. to simulate restoring an older backup (rollback tests). */
    public fun restore(state: StoreState) {
        commitLock.withLock {
            committed = state.copy()
            seq++
            for (k in rowSeq.keys) rowSeq[k] = seq
        }
    }

    override fun <T> inTransaction(body: TransactionBody<T>): T =
        if (isolation == Isolation.SERIALIZED) txLock.withLock { runOnce(body) } else runOnce(body)

    private fun <T> runOnce(body: TransactionBody<T>): T {
        val snapSeq: Long
        val snap: StoreState
        commitLock.withLock { snapSeq = seq; snap = committed.copy() }
        val tx = LoggingTransaction(snap)
        val result = body.run(tx)
        commitLock.withLock {
            for (k in tx.insertedReplayKeys) if (committed.replays.containsKey(k)) throw ReplayConflictException()
            for (k in tx.writtenKeys) {
                if (!honourVersionConflicts && k.startsWith("ver/")) continue
                if ((rowSeq[k] ?: 0L) > snapSeq) throw TransactionConflictException("write-write conflict on $k")
            }
            val next = committed.copy()
            for (f in tx.log) f(next)
            next.checkConstraints()
            seq++
            for (k in tx.writtenKeys) rowSeq[k] = seq
            committed = next
        }
        return result
    }
}
