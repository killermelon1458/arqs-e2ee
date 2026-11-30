package us.voidpoint.arqs.e2ee.testing

import us.voidpoint.arqs.e2ee.store.SecurityStore
import us.voidpoint.arqs.e2ee.store.StoreException
import us.voidpoint.arqs.e2ee.store.StoreTransaction
import us.voidpoint.arqs.e2ee.store.TransactionBody
import java.lang.reflect.InvocationHandler
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Proxy
import java.util.concurrent.atomic.AtomicInteger

/**
 * TEST-ONLY wrapper that injects storage faults around a delegate store:
 *  - [unavailable]: every transaction fails before running;
 *  - [failBeforeCommit]: the body runs, then the transaction aborts (rolled back) — a crash
 *    before commit;
 *  - [failAfterCommit]: the transaction commits, then the caller sees an exception — a crash or lost
 *    acknowledgment after commit;
 *  - [failOperation]: the named [StoreTransaction] method throws [failKind] when called.
 */
public class FaultInjectingSecurityStore(private val delegate: SecurityStore) : SecurityStore {
    @Volatile public var unavailable: Boolean = false
    public val failBeforeCommit: AtomicInteger = AtomicInteger(0)
    public val failAfterCommit: AtomicInteger = AtomicInteger(0)
    @Volatile public var failOperation: String? = null
    @Volatile public var failKind: StoreException.Kind = StoreException.Kind.UNAVAILABLE

    private class Abort : RuntimeException()

    override fun <T> inTransaction(body: TransactionBody<T>): T {
        if (unavailable) throw StoreException(StoreException.Kind.UNAVAILABLE, "test: store unavailable")
        val result = try {
            delegate.inTransaction { tx ->
                val r = body.run(wrap(tx))
                if (failBeforeCommit.getAndUpdate { if (it > 0) it - 1 else 0 } > 0) throw Abort()
                r
            }
        } catch (e: Abort) {
            throw StoreException(StoreException.Kind.UNAVAILABLE, "test: crash before commit")
        }
        if (failAfterCommit.getAndUpdate { if (it > 0) it - 1 else 0 } > 0) {
            throw StoreException(StoreException.Kind.UNAVAILABLE, "test: crash after commit")
        }
        return result
    }

    private fun wrap(tx: StoreTransaction): StoreTransaction {
        val h = InvocationHandler { _, m, args ->
            if (m.name == failOperation) throw StoreException(failKind, "test: injected failure in " + m.name)
            try { m.invoke(tx, *(args ?: emptyArray())) } catch (e: InvocationTargetException) { throw e.targetException }
        }
        val ifaces = if (tx is AppDataTransaction) arrayOf(StoreTransaction::class.java, AppDataTransaction::class.java)
        else arrayOf(StoreTransaction::class.java)
        return Proxy.newProxyInstance(javaClass.classLoader, ifaces, h) as StoreTransaction
    }
}
