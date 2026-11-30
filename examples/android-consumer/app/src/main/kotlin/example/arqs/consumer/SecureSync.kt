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
import us.voidpoint.arqs.e2ee.android.BackupExclusion
import us.voidpoint.arqs.e2ee.android.ResetListener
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

    /**
     * Startup check that the Room database holding the arqs_e2ee_* tables (with its -journal, -wal
     * and -shm siblings) is excluded from backup and device transfer by the rules the MANIFEST
     * declares. Pass the same resources as in AndroidManifest.xml.
     */
    fun backupReport(context: Context): BackupExclusion.Report =
        BackupExclusion.check(context, store, R.xml.data_extraction_rules, R.xml.backup_rules)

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

        /**
         * Opens the engine and, before anything else, redelivers any reset notification whose
         * delivery was interrupted (process death or a failing listener during AndroidE2ee.reset),
         * so transport routes of revoked relationships are always cleaned up. [onReset] must be idempotent.
         */
        fun open(
            context: Context,
            db: ConsumerDatabase,
            namespace: String = AndroidKeystoreKeyProtector.DEFAULT_NAMESPACE,
            onReset: ResetListener = ResetListener { /* app: drop transport routes of it.revokedRelationships */ },
        ): SecureSync {
            val runner = object : TransactionRunner {
                override fun <T> runInTransaction(body: Callable<T>): T = db.runInTransaction(body)
            }
            val store = SupportSqliteStores.create(db.openHelper.writableDatabase, runner)
            val protector = AndroidKeystoreKeyProtector.create(context, namespace)
            val clock = AndroidE2eeClock.create(context)
            AndroidE2ee.deliverPendingResetNotification(store, onReset)
            val e2ee = when (E2ee.probe(store)) {
                E2ee.IdentityStatus.ABSENT -> AndroidE2ee.initialize(store, protector, CONTEXT, clock = clock)
                // Never regenerates. A first "key not found" is transient (AND-17): do not reset on it;
                // reset only on a confirmed permanent IdentityLoadException and with user consent.
                E2ee.IdentityStatus.PRESENT -> AndroidE2ee.load(store, protector, clock = clock)
            }
            return SecureSync(db, store, e2ee)
        }
    }
}

@Suppress("unused")
private fun OpenResult.isDeferred() = status == OpenResult.Status.PAIRING_DEFERRED
@Suppress("unused")
private fun E2eeException.isKeyLoss() = category == ErrorCategory.IDENTITY_UNAVAILABLE
