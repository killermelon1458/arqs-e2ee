package us.voidpoint.arqs.e2ee.android

import android.content.Context
import android.database.sqlite.SQLiteConstraintException
import android.database.sqlite.SQLiteDatabase
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import androidx.test.core.app.ApplicationProvider
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import us.voidpoint.arqs.e2ee.AcceptanceHandler
import us.voidpoint.arqs.e2ee.ApplicationContext
import us.voidpoint.arqs.e2ee.E2ee
import us.voidpoint.arqs.e2ee.E2eeConfig
import us.voidpoint.arqs.e2ee.E2eeException
import us.voidpoint.arqs.e2ee.InspectedInvitation
import us.voidpoint.arqs.e2ee.InspectedResponse
import us.voidpoint.arqs.e2ee.PairingApproval
import us.voidpoint.arqs.e2ee.ReceiveOutcome
import us.voidpoint.arqs.e2ee.RelationshipId
import us.voidpoint.arqs.e2ee.android.testkit.FakeClock
import us.voidpoint.arqs.e2ee.android.testkit.SoftwareKeySource
import java.io.File
import java.util.UUID
import java.util.concurrent.Callable

/**
 * REVIEW (adversarial, AI-assisted) regression tests. Each test asserts the SAFE behaviour and
 * therefore FAILS on main at c3d9699 while the corresponding finding is open.
 */
@RunWith(RobolectricTestRunner::class)
class ReviewFindingsJvmTest {
    private val ctx: Context = ApplicationProvider.getApplicationContext()
    private val src = SoftwareKeySource()
    private val clock = FakeClock()
    private val config = E2eeConfig.defaults()
    private val appCtx = ApplicationContext.of("us.voidpoint.arqs.e2ee.android.review")
    private val closers = ArrayList<() -> Unit>()
    private val files = ArrayList<File>()

    @After fun cleanup() {
        for (c in closers.reversed()) runCatching { c() }
        for (f in files) for (s in listOf("", "-journal", "-wal", "-shm")) File(f.path + s).delete()
    }

    private fun uid() = UUID.randomUUID().toString().replace("-", "").take(10)

    private fun protector(ns: String) = AndroidKeystoreKeyProtector(ns, KeystorePolicy.defaults(), src)

    private fun standalone(name: String): AndroidSqliteSecurityStore =
        AndroidSqliteSecurityStore.openStandalone(ctx, name).also { s ->
            closers += { s.close() }
            files += File(AndroidSqliteSecurityStore.standaloneDirectory(ctx), "$name.db")
        }

    private fun pair(a: E2ee, b: E2ee): RelationshipId {
        val inv = a.createInvitation()
        val seen = b.inspect(inv.text()) as InspectedInvitation
        val acc = b.acceptInvitation(seen, PairingApproval.of(seen.peerIdentityId))
        val resp = a.inspect(acc.responseText()) as InspectedResponse
        return a.completePairing(resp, PairingApproval.of(resp.peerIdentityId)).relationshipId
    }

    /** Room-like runner on a SupportSQLiteDatabase (Room compat mode ends in framework begin/endTransaction). */
    private fun roomLikeRunner(db: SupportSQLiteDatabase) = object : TransactionRunner {
        override fun <T> runInTransaction(body: Callable<T>): T {
            db.beginTransaction()
            try { val r = body.call(); db.setTransactionSuccessful(); return r } finally { db.endTransaction() }
        }
    }

    /**
     * R-01. Shared/Room mode: a DAO call inside the AcceptanceHandler opens a NESTED framework
     * transaction (Room's generated @Insert does begin/setSuccessful/endTransaction). If that DAO
     * call fails and the application catches the exception (e.g. "operation ID already applied",
     * the application-level idempotency §9 recommends), Android marks the outer transaction failed
     * and silently ROLLS IT BACK at endTransaction. The engine nevertheless returns ACCEPTED, so the
     * carrier ACKs and the message is lost: nothing (no replay record, no inbox row) committed.
     */
    @Test fun r01_caughtNestedDaoFailureInsideHandlerMustNotReportAcceptedWithoutCommit() {
        val name = "review-shared-${uid()}.db"
        val helper = FrameworkSQLiteOpenHelperFactory().create(
            SupportSQLiteOpenHelper.Configuration.builder(ctx).name(name).callback(object : SupportSQLiteOpenHelper.Callback(1) {
                override fun onCreate(db: SupportSQLiteDatabase) {
                    db.execSQL("CREATE TABLE applied_ops (op_id TEXT PRIMARY KEY NOT NULL)")
                    db.execSQL("CREATE TABLE inbox (mid BLOB PRIMARY KEY NOT NULL, payload BLOB NOT NULL)")
                }
                override fun onUpgrade(db: SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) {}
            }).build())
        closers += { helper.close() }
        files += ctx.getDatabasePath(name)
        val db = helper.writableDatabase
        val bStore = SupportSqliteStores.create(db, roomLikeRunner(db))
        val b = AndroidE2ee.initialize(bStore, protector("rvb${uid()}"), appCtx, config, clock)
        val a = AndroidE2ee.initialize(standalone("rva${uid()}"), protector("rva${uid()}"), appCtx, config, clock)
        val rid = pair(a, b)

        // An operation ID the app already applied earlier (e.g. same business op sent twice under different message IDs).
        db.execSQL("INSERT INTO applied_ops (op_id) VALUES ('op-1')")

        /** What a Room @Insert DAO method does (nested transaction on the same connection/thread). */
        fun daoInsert(sql: String, vararg args: Any) {
            db.beginTransaction()
            try { db.execSQL(sql, args); db.setTransactionSuccessful() } finally { db.endTransaction() }
        }

        val handler = AcceptanceHandler { _, m ->
            daoInsert("INSERT INTO inbox (mid, payload) VALUES (?, ?)", m.messageId.toByteArray(), m.payload())
            try {
                daoInsert("INSERT INTO applied_ops (op_id) VALUES (?)", "op-1")
            } catch (_: SQLiteConstraintException) {
                // application-level idempotency: "already applied" -> nothing more to do
            }
        }

        val env = a.seal(rid, "op-1".toByteArray()).envelopeBytes()
        val v = b.open(env).verifiedMessage!!
        val r = b.acceptVerified(v, handler)

        val committedReplay = bStore.inTransaction { t ->
            t.readReplay(v.relationshipId.toByteArray(), v.senderIdentityId.toByteArray(), v.messageId.toByteArray())
        }
        val inboxRows = db.query("SELECT COUNT(*) FROM inbox").use { c -> c.moveToFirst(); c.getInt(0) }
        if (r.outcome == ReceiveOutcome.ACCEPTED) {
            assertNotNull("engine reported ACCEPTED but the replay record was silently rolled back", committedReplay)
            assertEquals("engine reported ACCEPTED but the inbox write was silently rolled back", 1, inboxRows)
        }
        // A redelivery of the same envelope must be a DUPLICATE once ACCEPTED was reported.
        val again = b.acceptVerified(b.open(env).verifiedMessage!!, AcceptanceHandler { _, _ -> })
        if (r.outcome == ReceiveOutcome.ACCEPTED) assertEquals(ReceiveOutcome.DUPLICATE, again.outcome)
    }

    /**
     * R-02. Reset notification journal: a second reset OVERWRITES an undelivered journal of an
     * earlier committed reset before it knows whether it will commit. If the second reset then
     * fails (e.g. Keystore temporarily unavailable), deliverPendingResetNotification sees the
     * identity unchanged and discards the journal: the first reset's notification (the revoked
     * relationships that need transport cleanup) is lost forever.
     */
    @Test fun r02_failedSecondResetMustNotLoseUndeliveredFirstResetNotification() {
        val a = AndroidE2ee.initialize(standalone("rna${uid()}"), protector("rna${uid()}"), appCtx, config, clock)
        val bStore = standalone("rnb${uid()}")
        val bProt = protector("rnb${uid()}")
        val b = AndroidE2ee.initialize(bStore, bProt, appCtx, config, clock)
        val rid = pair(a, b)
        try {
            AndroidE2ee.reset(bStore, bProt, appCtx, { throw IllegalStateException("process died during notification") }, config, clock)
            fail()
        } catch (_: IllegalStateException) { /* reset committed, notification pending */ }
        // The app retries a reset (or the user taps it again) before redelivering; Keystore is busy.
        src.unavailable = true
        try {
            AndroidE2ee.reset(bStore, bProt, appCtx, { }, config, clock)
            fail("expected key generation failure")
        } catch (_: E2eeException) { /* expected: nothing committed */ }
        src.unavailable = false

        val got = ArrayList<List<RelationshipId>>()
        val delivered = AndroidE2ee.deliverPendingResetNotification(bStore) { got += it.revokedRelationships }
        assertTrue("first reset's pending notification was discarded", delivered)
        assertEquals(listOf(rid), got.single())
    }

    /**
     * R-03. Two stores (two identities) whose protectors share a namespace — the default
     * `AndroidKeystoreKeyProtector.create()` namespace, for example — destroy each other's wrapping
     * keys: initialize/reset prune every alias of the namespace except the one in THEIR store.
     * Nothing in the store or protector detects the sharing; the first identity becomes
     * permanently KEY_MISSING.
     */
    @Test fun r03_secondIdentityInSameNamespaceMustNotDestroyFirstIdentityKey() {
        val ns = AndroidKeystoreKeyProtector.DEFAULT_NAMESPACE
        val sx = standalone("nsx${uid()}")
        val sy = standalone("nsy${uid()}")
        AndroidE2ee.initialize(sx, protector(ns), appCtx, config, clock)
        // Either this succeeds without harming sx, or it is refused because the namespace is in use.
        try {
            AndroidE2ee.initialize(sy, protector(ns), appCtx, config, clock)
        } catch (_: Exception) { /* refusing is an acceptable fix */ }
        try {
            AndroidE2ee.load(sx, protector(ns), config, clock)
        } catch (e: IdentityLoadException) {
            fail("first identity destroyed by second initialize: ${e.keyFailure?.reason}")
        }
    }

    /**
     * R-08 (low). BackupExclusion.covers() trims whitespace from rule paths, but the platform
     * (FullBackup.BackupScheme, API 26 and 31 bytecode) does not: it canonicalizes
     * `new File(domainDir, path)` literally. A padded path therefore excludes nothing on the device
     * while the runtime check reports the store as excluded (false negative).
     */
    @Test fun r08_paddedRulePathMustNotCountAsExclusion() {
        val p = BackupExclusion.RulePath("root", "no_backup/arqs-e2ee/security.db")
        val padded = BackupExclusion.SectionRules(emptyList(), listOf(BackupExclusion.RulePath("root", " no_backup/arqs-e2ee")))
        val report = BackupExclusion.evaluate(true, 36, 36, listOf(p),
            mapOf(BackupExclusion.Section.CLOUD_BACKUP to padded, BackupExclusion.Section.DEVICE_TRANSFER to padded), padded)
        assertTrue("padded rule reported as excluding the store", !report.isExcluded)
    }

    /**
     * R-04. Concurrent resets (double tap, or two processes) on one store: reset A prunes Keystore
     * aliases while reset B has generated its key but not yet committed. A deletes B's key, then B
     * commits an identity whose wrapping key no longer exists. B's returned engine works in memory
     * until the next process start, then the identity is permanently KEY_MISSING (and anything
     * paired meanwhile is lost).
     *
     * Adjusted with the AR-04 fix (property unchanged): the in-process namespace lock now
     * serializes resets, so running A on another thread while B holds the lock would deadlock on
     * `t.join()`. A therefore uses the lock-free internal path, i.e. it behaves like a SECOND
     * PROCESS, which only the store-owned key registry can protect against. The trigger is "B's new
     * key exists but is not committed" (key count grew) instead of a transaction-call count.
     */
    @Test fun r04_concurrentResetMustNotCommitIdentityWithDeletedKey() {
        val name = "rr${uid()}"
        val f = File(AndroidSqliteSecurityStore.standaloneDirectory(ctx).also { it.mkdirs() }, "$name.db")
        files += f
        val db = SQLiteDatabase.openOrCreateDatabase(f, null)
        closers += { db.close() }
        var armed: Thread? = null
        var keysBefore = 0
        var fired = false
        lateinit var store: AndroidSqliteSecurityStore
        lateinit var prot: AndroidKeystoreKeyProtector
        val runner = object : TransactionRunner {
            override fun <T> runInTransaction(body: Callable<T>): T {
                if (Thread.currentThread() === armed && src.keys.size > keysBefore) {
                    armed = null; fired = true
                    // B is between wrap (key exists) and its commit: A runs a complete reset now.
                    val t = Thread { AndroidE2ee.resetUnlocked(store, prot, appCtx, { }, config, clock) }
                    t.start(); t.join()
                }
                db.beginTransaction()
                try { val r = body.call(); db.setTransactionSuccessful(); return r } finally { db.endTransaction() }
            }
        }
        store = AndroidSqliteSecurityStore.forFrameworkDatabase(db, runner)
        prot = protector("rr${uid()}")
        AndroidE2ee.initialize(store, prot, appCtx, config, clock)
        keysBefore = src.keys.size
        armed = Thread.currentThread()
        AndroidE2ee.reset(store, prot, appCtx, { }, config, clock) // reset B
        assertTrue("trigger did not fire", fired)
        try {
            AndroidE2ee.load(store, prot, config, clock)
        } catch (e: IdentityLoadException) {
            fail("committed identity has no wrapping key after concurrent resets: ${e.keyFailure?.reason}")
        }
    }
}
