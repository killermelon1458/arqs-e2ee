package us.voidpoint.arqs.e2ee.testing

import us.voidpoint.arqs.e2ee.store.ReplayConflictException
import us.voidpoint.arqs.e2ee.store.SecurityStore
import us.voidpoint.arqs.e2ee.store.TransactionBody
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * TEST-ONLY volatile store. Must be selected explicitly; never a production fallback.
 *
 * [Isolation.SERIALIZED] holds one lock for the whole transaction. [Isolation.OPTIMISTIC] lets
 * transactions run concurrently on snapshots and enforces only the replay-key uniqueness at commit
 * (like a database unique index), which exercises the engine's conflict-reclassification path.
 */
public class InMemorySecurityStore @JvmOverloads constructor(private val isolation: Isolation = Isolation.SERIALIZED) : SecurityStore {
    public enum class Isolation { SERIALIZED, OPTIMISTIC }

    private val txLock = ReentrantLock(true)
    private val commitLock = ReentrantLock()
    @Volatile private var committed = StoreState()

    /** Snapshot of the committed state (for assertions). */
    public fun snapshot(): StoreState = commitLock.withLock { committed.copy() }

    /** Replaces the committed state, e.g. to simulate restoring an older backup (rollback tests). */
    public fun restore(state: StoreState) { commitLock.withLock { committed = state.copy() } }

    override fun <T> inTransaction(body: TransactionBody<T>): T =
        if (isolation == Isolation.SERIALIZED) txLock.withLock { runOnce(body) } else runOnce(body)

    private fun <T> runOnce(body: TransactionBody<T>): T {
        val tx = LoggingTransaction(commitLock.withLock { committed.copy() })
        val result = body.run(tx)
        commitLock.withLock {
            for (k in tx.insertedReplayKeys) if (committed.replays.containsKey(k)) throw ReplayConflictException()
            val next = committed.copy()
            for (f in tx.log) f(next)
            committed = next
        }
        return result
    }
}
