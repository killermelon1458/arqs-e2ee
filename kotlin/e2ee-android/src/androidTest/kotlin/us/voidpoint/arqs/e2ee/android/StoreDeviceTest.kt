package us.voidpoint.arqs.e2ee.android

import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import us.voidpoint.arqs.e2ee.ApplicationContext
import us.voidpoint.arqs.e2ee.E2ee
import us.voidpoint.arqs.e2ee.InspectedInvitation
import us.voidpoint.arqs.e2ee.InspectedResponse
import us.voidpoint.arqs.e2ee.PairingApproval
import us.voidpoint.arqs.e2ee.ReceiveOutcome
import us.voidpoint.arqs.e2ee.android.testkit.FakeClock
import us.voidpoint.arqs.e2ee.android.testkit.TestInboxTable
import us.voidpoint.arqs.e2ee.store.StoreException
import java.io.File
import java.security.KeyStore
import java.util.Collections
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** SQLite durability settings and the shared-database (application transaction) mode on device. */
@RunWith(AndroidJUnit4::class)
class StoreDeviceTest {
    private val ctx = DeviceSupport.context
    private val appCtx = ApplicationContext.of("us.voidpoint.arqs.e2ee.android.test")

    @Test fun standaloneStoreIsDurableAndAppPrivate() {
        val s = AndroidSqliteSecurityStore.openStandalone(ctx, "durability" + System.nanoTime())
        try {
            DeviceSupport.log("SQLITE|synchronous=${s.pragma("synchronous")} journal_mode=${s.pragma("journal_mode")} " +
                "sqlite_version=${s.inTransaction { (it as SqliteStoreTransaction).sql.query("SELECT sqlite_version()", emptyArray()).use { c -> c.moveToFirst(); c.getString(0) } }}")
            assertEquals("2", s.pragma("synchronous")) // FULL
            val f = s.databaseFile!!.canonicalFile
            assertTrue(f.path.startsWith(ctx.noBackupFilesDir.canonicalPath))
            val report = BackupExclusion.check(ctx, s, R.xml.arqs_e2ee_data_extraction_rules, R.xml.arqs_e2ee_full_backup_content)
            DeviceSupport.log("BACKUP|$report")
            assertTrue(report.issues.toString(), report.isExcluded)
        } finally { s.close(); s.databaseFile!!.delete() }
    }

    /**
     * Shared mode: the security tables live in an application database opened through androidx.sqlite
     * (as Room does) and the application supplies the transaction boundary. Messages are accepted
     * concurrently; the application inbox write commits or rolls back with the replay record.
     */
    @Test fun sharedDatabaseModeWithApplicationTransactionBoundary() {
        val name = "shared-app-" + System.nanoTime() + ".db"
        val helper = FrameworkSQLiteOpenHelperFactory().create(
            SupportSQLiteOpenHelper.Configuration.builder(ctx).name(name).callback(object : SupportSQLiteOpenHelper.Callback(1) {
                override fun onCreate(db: SupportSQLiteDatabase) { db.execSQL(TestInboxTable.CREATE) }
                override fun onUpgrade(db: SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) {}
            }).build())
        helper.setWriteAheadLoggingEnabled(true)
        val db = helper.writableDatabase
        var boundaries = 0
        val runner = object : TransactionRunner {
            override fun <T> runInTransaction(body: Callable<T>): T {
                synchronized(this) { boundaries++ }
                db.beginTransactionNonExclusive() // what Room uses in WAL mode
                try { val r = body.call(); db.setTransactionSuccessful(); return r } finally { db.endTransaction() }
            }
        }
        val clock = FakeClock()
        val pB = AndroidKeystoreKeyProtector.create(DeviceSupport.namespace("shB"))
        val pA = AndroidKeystoreKeyProtector.create(DeviceSupport.namespace("shA"))
        val storeB = SupportSqliteStores.create(db, runner)
        val storeA = AndroidSqliteSecurityStore.openStandalone(ctx, "sharedpeer" + System.nanoTime())
        try {
            val b = AndroidE2ee.initialize(storeB, pB, appCtx, clock = clock)
            val a = AndroidE2ee.initialize(storeA, pA, appCtx, clock = clock)
            val inv = a.createInvitation()
            val seen = b.inspect(inv.text()) as InspectedInvitation
            val acc = b.acceptInvitation(seen, PairingApproval.of(seen.peerIdentityId))
            val resp = a.inspect(acc.responseText()) as InspectedResponse
            val rid = a.completePairing(resp, PairingApproval.of(resp.peerIdentityId)).relationshipId
            // application transaction failure rolls back the replay insertion
            val env0 = a.seal(rid, "first".toByteArray()).envelopeBytes()
            val failed = b.acceptVerified(b.open(env0).verifiedMessage!!, TestInboxTable.handler(IllegalStateException("app rollback")))
            assertEquals(ReceiveOutcome.TRANSIENT, failed.outcome)
            assertEquals(0L, count(db))
            // concurrent acceptance of duplicates and distinct messages
            val envs = (0 until 6).map { a.seal(rid, byteArrayOf(it.toByte())).envelopeBytes() }
            val deliveries = (envs + envs + listOf(env0, env0)).shuffled()
            val pool = Executors.newFixedThreadPool(6)
            val start = CountDownLatch(1)
            val outcomes = Collections.synchronizedList(ArrayList<ReceiveOutcome>())
            for (e in deliveries) pool.execute { start.await(); outcomes += b.acceptVerified(b.open(e).verifiedMessage!!, TestInboxTable.handler()).outcome }
            start.countDown(); pool.shutdown(); assertTrue(pool.awaitTermination(120, TimeUnit.SECONDS))
            assertEquals(7, outcomes.count { it == ReceiveOutcome.ACCEPTED })
            assertEquals(7, outcomes.count { it == ReceiveOutcome.DUPLICATE })
            assertEquals(7L, count(db))
            assertEquals(7L, storeB.inTransaction { it.countReplays() })
            // nesting inside an application transaction is rejected explicitly, not silently
            db.beginTransaction()
            try {
                try { storeB.inTransaction { }; fail() } catch (e: StoreException) { assertEquals(StoreException.Kind.UNAVAILABLE, e.kind) }
            } finally { db.endTransaction() }
            // restart: reopen the application database and reload the engine
            helper.close()
            val helper2 = FrameworkSQLiteOpenHelperFactory().create(
                SupportSQLiteOpenHelper.Configuration.builder(ctx).name(name).callback(object : SupportSQLiteOpenHelper.Callback(1) {
                    override fun onCreate(db: SupportSQLiteDatabase) {}
                    override fun onUpgrade(db: SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) {}
                }).build())
            val db2 = helper2.writableDatabase
            val b2: E2ee = AndroidE2ee.load(SupportSqliteStores.create(db2), pB, clock = clock)
            assertEquals(b.identityId, b2.identityId)
            assertEquals(ReceiveOutcome.DUPLICATE, b2.acceptVerified(b2.open(env0).verifiedMessage!!, TestInboxTable.handler()).outcome)
            assertNotNull(b2.relationships().singleOrNull())
            helper2.close()
            assertTrue(boundaries > 10)
        } finally {
            storeA.close(); storeA.databaseFile?.delete()
            ctx.deleteDatabase(name)
            val ks = KeyStore.getInstance("AndroidKeyStore"); ks.load(null)
            for (p in listOf(pA, pB)) for (al in p.aliases()) ks.deleteEntry(al)
        }
        assertNull(null)
    }

    private fun count(db: SupportSQLiteDatabase): Long = db.query("SELECT COUNT(*) FROM app_inbox").use { it.moveToFirst(); it.getLong(0) }
}
