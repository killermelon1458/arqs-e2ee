package example.arqs.consumer

import android.content.Context
import us.voidpoint.arqs.e2ee.AcceptanceHandler
import us.voidpoint.arqs.e2ee.AcceptanceResult
import us.voidpoint.arqs.e2ee.ApplicationContext
import us.voidpoint.arqs.e2ee.E2ee
import us.voidpoint.arqs.e2ee.OpenResult
import us.voidpoint.arqs.e2ee.ReceiveOutcome
import us.voidpoint.arqs.e2ee.android.AndroidE2ee
import us.voidpoint.arqs.e2ee.android.AndroidE2eeClock
import us.voidpoint.arqs.e2ee.android.AndroidKeystoreKeyProtector
import us.voidpoint.arqs.e2ee.android.AndroidSqliteSecurityStore
import us.voidpoint.arqs.e2ee.android.SupportSqliteStores
import us.voidpoint.arqs.e2ee.android.TransactionRunner
import us.voidpoint.arqs.e2ee.E2eeException
import us.voidpoint.arqs.e2ee.ErrorCategory
import java.util.concurrent.Callable

/**
 * How an app like Pumping Tracker wires the adapter into its Room database (shared mode):
 * the security tables live in the Room DB, the transaction boundary is Room's runInTransaction,
 * and the AcceptanceHandler writes Room entities through DAOs inside that same transaction.
 * All calls block: run them on a background dispatcher, never on the main thread.
 */
class SecureSync private constructor(val db: ConsumerDatabase, val store: AndroidSqliteSecurityStore, val e2ee: E2ee) {

    /** Verified + durably accepted, or classified failure. ACK the transport only on ACCEPTED/DUPLICATE. */
    fun receive(envelope: ByteArray, failInsideTransaction: Boolean = false): ReceiveOutcome {
        val opened = e2ee.open(envelope)
        val v = opened.verifiedMessage ?: return opened.outcome!!
        val handler = AcceptanceHandler { _, m ->
            db.inbox().insert(InboxMessage(m.messageId.toHex(), m.relationshipId.toHex(), m.payload()))
            if (failInsideTransaction) throw IllegalStateException("simulated app failure before commit")
        }
        val r: AcceptanceResult = e2ee.acceptVerified(v, handler)
        return r.outcome
    }

    companion object {
        val CONTEXT: ApplicationContext = ApplicationContext.of("example.arqs.consumer.sync")

        fun open(context: Context, db: ConsumerDatabase, namespace: String = AndroidKeystoreKeyProtector.DEFAULT_NAMESPACE): SecureSync {
            val runner = object : TransactionRunner {
                override fun <T> runInTransaction(body: Callable<T>): T = db.runInTransaction(body)
            }
            val store = SupportSqliteStores.create(db.openHelper.writableDatabase, runner)
            val protector = AndroidKeystoreKeyProtector.create(context, namespace)
            val clock = AndroidE2eeClock.create(context)
            val e2ee = when (E2ee.probe(store)) {
                E2ee.IdentityStatus.ABSENT -> AndroidE2ee.initialize(store, protector, CONTEXT, clock = clock)
                E2ee.IdentityStatus.PRESENT -> AndroidE2ee.load(store, protector, clock = clock) // never regenerates
            }
            return SecureSync(db, store, e2ee)
        }
    }
}

@Suppress("unused")
private fun OpenResult.isDeferred() = status == OpenResult.Status.PAIRING_DEFERRED
@Suppress("unused")
private fun E2eeException.isKeyLoss() = category == ErrorCategory.IDENTITY_UNAVAILABLE
