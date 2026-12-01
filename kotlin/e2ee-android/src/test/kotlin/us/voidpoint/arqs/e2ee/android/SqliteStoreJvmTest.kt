package us.voidpoint.arqs.e2ee.android

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import androidx.test.core.app.ApplicationProvider
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import us.voidpoint.arqs.e2ee.store.ClockRecord
import us.voidpoint.arqs.e2ee.store.DeferralRecord
import us.voidpoint.arqs.e2ee.store.IdentityRecord
import us.voidpoint.arqs.e2ee.store.InvitationRecord
import us.voidpoint.arqs.e2ee.store.InvitationState
import us.voidpoint.arqs.e2ee.store.RelationshipRecord
import us.voidpoint.arqs.e2ee.store.RelationshipState
import us.voidpoint.arqs.e2ee.store.ReplayConflictException
import us.voidpoint.arqs.e2ee.store.ReplayRecord
import us.voidpoint.arqs.e2ee.store.ResponderRecord
import us.voidpoint.arqs.e2ee.store.ResponderState
import us.voidpoint.arqs.e2ee.store.Role
import us.voidpoint.arqs.e2ee.store.SecurityStore
import us.voidpoint.arqs.e2ee.store.StoreException
import us.voidpoint.arqs.e2ee.store.TerminalReason
import java.io.File
import java.util.concurrent.Callable

/** SQLite store semantics on the JVM (Robolectric native SQLite). */
@RunWith(RobolectricTestRunner::class)
class SqliteStoreJvmTest {
    private val ctx: Context = ApplicationProvider.getApplicationContext()
    private lateinit var store: AndroidSqliteSecurityStore

    private fun b(n: Int, v: Int) = ByteArray(n) { v.toByte() }

    @Before fun open() { store = AndroidSqliteSecurityStore.openStandalone(ctx, "unit") }
    @After fun close() { store.close(); File(AndroidSqliteSecurityStore.standaloneDirectory(ctx), "unit.db").delete() }

    private fun inv(id: Int, state: InvitationState = InvitationState.PENDING) =
        InvitationRecord(b(32, id), "ctx", b(10, id), 1, 2, 1, "boot:1", 5, state, TerminalReason.NONE, null, null)

    private fun rel(id: Int, state: RelationshipState = RelationshipState.ACTIVE) =
        RelationshipRecord(b(32, id), b(32, id + 100), b(32, 1), b(32, 2), "ctx", "hpke-ed25519.v1", Role.RESPONDER, state, 7, 0)

    @Test fun standaloneLivesInNoBackupDirWithFullSync() {
        val f = store.databaseFile!!.canonicalFile
        assertTrue(f.path.startsWith(ctx.noBackupFilesDir.canonicalPath + "/arqs-e2ee/"))
        assertEquals("2", store.pragma("synchronous"))
    }

    @Test fun recordsRoundTripAndOverwriteByKey() {
        store.inTransaction { t ->
            assertNull(t.readIdentity())
            t.writeIdentity(IdentityRecord("ctx", b(32, 1), b(32, 2), b(80, 3), 42))
            t.writeClock(ClockRecord(10, 1, true))
            t.writeInvitation(inv(1)); t.writeInvitation(inv(2))
            t.writeInvitation(inv(1).withState(InvitationState.EXPIRED, TerminalReason.EXPIRED_WALL_CLOCK))
            t.writeRelationship(rel(5)); t.writeRelationship(rel(5).revoked(99))
            t.writeResponder(ResponderRecord(b(32, 9), b(32, 8), "ctx", b(32, 7), b(5, 1), b(6, 2), b(32, 5), ResponderState.RESPONDED))
            t.insertReplay(ReplayRecord(b(32, 5), b(32, 6), b(16, 1), b(32, 4)))
            t.writeDeferral(DeferralRecord(b(32, 3), b(100, 1), 100, 1, 2, listOf(b(32, 1), b(32, 2)), false, "boot:7", 123_456_789L))
            t.writeDeferral(DeferralRecord(b(32, 4), b(10, 1), 10, 1, 2, listOf(b(32, 1)), false))
            t.deleteDeferral(b(32, 4))
        }
        store.inTransaction { t ->
            val id = t.readIdentity()!!
            assertArrayEquals(b(80, 3), id.protectedPrivateKeys); assertEquals(42, id.createdAtMillis)
            val c = t.readClock()!!; assertEquals(10, c.highWaterMillis); assertTrue(c.awaitingAcknowledgment)
            assertEquals(2, t.listInvitations().size)
            assertEquals(InvitationState.EXPIRED, t.readInvitation(b(32, 1))!!.state)
            assertEquals("boot:1", t.readInvitation(b(32, 1))!!.monotonicDomain)
            assertEquals(RelationshipState.REVOKED, t.readRelationship(b(32, 5))!!.state)
            assertEquals(99, t.readRelationship(b(32, 5))!!.revokedAtMillis)
            assertNotNull(t.findResponderByCollisionIndex(b(32, 8), "ctx", b(32, 7)))
            assertNull(t.findResponderByCollisionIndex(b(32, 8), "ctx2", b(32, 7)))
            assertArrayEquals(b(32, 4), t.readReplay(b(32, 5), b(32, 6), b(16, 1))!!.contentDigest)
            assertEquals(1, t.countReplays())
            val d = t.listDeferrals().single(); assertEquals(2, d.eligibleInvitationIds.size); assertArrayEquals(b(100, 1), d.ciphertext)
            assertEquals("boot:7", d.monotonicDomain); assertEquals(123_456_789L, d.monotonicReceiptNanos)
            t.writeDeferral(d.asTerminalMarker())
            assertNull(t.listDeferrals().single().ciphertext)
            assertEquals("boot:7", t.listDeferrals().single().monotonicDomain)
            t.deleteDeferral(b(32, 3))
            assertTrue(t.listDeferrals().isEmpty())
        }
    }

    @Test fun replayKeyUniqueAndConflictRollsBackWholeTransaction() {
        store.inTransaction { it.insertReplay(ReplayRecord(b(32, 1), b(32, 2), b(16, 3), b(32, 4))) }
        try {
            store.inTransaction { t ->
                t.writeRelationship(rel(9))
                t.insertReplay(ReplayRecord(b(32, 1), b(32, 2), b(16, 3), b(32, 5)))
            }
            fail()
        } catch (e: ReplayConflictException) { /* expected */ }
        store.inTransaction { t -> assertNull(t.readRelationship(b(32, 9))); assertEquals(1, t.countReplays()) }
    }

    @Test fun collisionIndexIsNeverSilentlyOverwritten() {
        val r = ResponderRecord(b(32, 9), b(32, 8), "ctx", b(32, 7), b(5, 1), b(6, 2), b(32, 5), ResponderState.RESPONDED)
        store.inTransaction { it.writeResponder(r) }
        try {
            store.inTransaction { it.writeResponder(ResponderRecord(b(32, 10), b(32, 8), "ctx", b(32, 7), b(5, 1), b(6, 2), b(32, 6), ResponderState.RESPONDED)) }
            fail()
        } catch (e: StoreException) { /* UNIQUE index */ }
        store.inTransaction { t -> assertEquals(1, t.listResponders().size); assertArrayEquals(b(32, 9), t.listResponders()[0].invitationHash) }
        store.inTransaction { it.writeResponder(r.withState(ResponderState.REVOKED)) }
        store.inTransaction { t -> assertEquals(ResponderState.REVOKED, t.readResponder(b(32, 9))!!.state) }
    }

    @Test fun bodyExceptionRollsBackAndPropagatesUnchanged() {
        class Boom : Exception()
        try {
            store.inTransaction { t -> t.writeRelationship(rel(3)); throw Boom() }
            fail()
        } catch (e: Boom) { /* unchanged */ }
        store.inTransaction { t -> assertNull(t.readRelationship(b(32, 3))) }
    }

    @Test fun nestedTransactionsAreRejected() {
        try {
            store.inTransaction { store.inTransaction { } }
            fail()
        } catch (e: StoreException) {
            assertEquals(StoreException.Kind.UNAVAILABLE, e.kind)
        }
    }

    @Test fun transactionObjectExpires() {
        var leaked: SqliteStoreTransaction? = null
        store.inTransaction { t -> leaked = t as SqliteStoreTransaction }
        try { leaked!!.readIdentity(); fail() } catch (_: IllegalStateException) {}
    }

    @Test fun clearAllRemovesEverySecurityRecord() {
        store.inTransaction { t ->
            t.writeIdentity(IdentityRecord("ctx", b(32, 1), b(32, 2), b(80, 3), 42)); t.writeRelationship(rel(1))
            t.writeInvitation(inv(1)); t.insertReplay(ReplayRecord(b(32, 1), b(32, 2), b(16, 3), b(32, 4)))
        }
        store.inTransaction { it.clearAll() }
        store.inTransaction { t ->
            assertNull(t.readIdentity()); assertTrue(t.listRelationships().isEmpty()); assertTrue(t.listInvitations().isEmpty())
            assertEquals(0, t.countReplays())
        }
    }

    @Test fun corruptRowsAreReportedNotGuessed() {
        store.inTransaction { it.writeRelationship(rel(1)) }
        val f = store.databaseFile!!
        store.close()
        SQLiteDatabase.openDatabase(f.path, null, 0).use { it.execSQL("UPDATE arqs_e2ee_relationship SET state = 'BOGUS'") }
        store = AndroidSqliteSecurityStore.openStandalone(f)
        try { store.inTransaction { it.listRelationships() }; fail() } catch (e: StoreException) {
            assertEquals(StoreException.Kind.CORRUPT, e.kind)
        }
    }

    @Test fun unsupportedSchemaVersionIsCorrupt() {
        val f = store.databaseFile!!
        store.close()
        SQLiteDatabase.openDatabase(f.path, null, 0).use { it.execSQL("UPDATE arqs_e2ee_meta SET v = 99 WHERE k = 'schema_version'") }
        try { AndroidSqliteSecurityStore.openStandalone(f); fail() } catch (e: StoreException) {
            assertEquals(StoreException.Kind.CORRUPT, e.kind)
        }
        SQLiteDatabase.openDatabase(f.path, null, 0).use { it.execSQL("UPDATE arqs_e2ee_meta SET v = 1 WHERE k = 'schema_version'") }
        store = AndroidSqliteSecurityStore.openStandalone(f)
    }

    /** v2 -> v3 (Draft Revision 5): deferral rows gain a monotonic anchor; existing rows get none. */
    @Test fun migratesV2DeferralTableWithoutAnchor() {
        val f = store.databaseFile!!
        store.close()
        SQLiteDatabase.openDatabase(f.path, null, 0).use { db ->
            db.execSQL("DROP TABLE arqs_e2ee_deferral")
            db.execSQL("CREATE TABLE arqs_e2ee_deferral (digest BLOB PRIMARY KEY NOT NULL, ciphertext BLOB, size_bytes INTEGER NOT NULL, " +
                "first_receipt_ms INTEGER NOT NULL, deadline_ms INTEGER NOT NULL, eligible BLOB NOT NULL, terminal INTEGER NOT NULL)")
            db.execSQL("INSERT INTO arqs_e2ee_deferral VALUES (?, ?, 3, 5, 6, ?, 0)",
                arrayOf<Any>(b(32, 1), b(3, 2), AndroidSqliteSecurityStore.packIds(listOf(b(32, 9)))))
            db.execSQL("UPDATE arqs_e2ee_meta SET v = 2 WHERE k = 'schema_version'")
        }
        store = AndroidSqliteSecurityStore.openStandalone(f)
        store.inTransaction { t ->
            val d = t.listDeferrals().single()
            assertNull(d.monotonicDomain); assertEquals(0L, d.monotonicReceiptNanos); assertEquals(6L, d.deadlineMillis)
            val v = (t as SqliteStoreTransaction).sql.query("SELECT v FROM arqs_e2ee_meta WHERE k = 'schema_version'", emptyArray())
                .use { it.moveToFirst(); it.getLong(0) }
            assertEquals(AndroidSqliteSecurityStore.SCHEMA_VERSION, v)
            t.writeDeferral(DeferralRecord(b(32, 2), b(3, 2), 3, 5, 6, listOf(b(32, 9)), false, "boot:1", 9))
            assertEquals("boot:1", t.listDeferrals().first { it.digest.contentEquals(b(32, 2)) }.monotonicDomain)
        }
    }

    @Test fun onlyOneInstancePerFile() {
        try { AndroidSqliteSecurityStore.openStandalone(ctx, "unit"); fail() } catch (e: StoreException) {
            assertEquals(StoreException.Kind.UNAVAILABLE, e.kind)
        }
    }

    @Test fun persistsAcrossReopen() {
        store.inTransaction { it.writeRelationship(rel(4)) }
        store.close()
        store = AndroidSqliteSecurityStore.openStandalone(ctx, "unit")
        store.inTransaction { t -> assertNotNull(t.readRelationship(b(32, 4))) }
    }

    @Test fun supportSqliteModeWithApplicationRunner() {
        val helper = FrameworkSQLiteOpenHelperFactory().create(
            SupportSQLiteOpenHelper.Configuration.builder(ctx).name("support-unit.db").callback(object : SupportSQLiteOpenHelper.Callback(1) {
                override fun onCreate(db: androidx.sqlite.db.SupportSQLiteDatabase) { db.execSQL("CREATE TABLE app (x INTEGER)") }
                override fun onUpgrade(db: androidx.sqlite.db.SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) {}
            }).build())
        val db = helper.writableDatabase
        var runs = 0
        val runner = object : TransactionRunner {
            override fun <T> runInTransaction(body: Callable<T>): T {
                runs++
                db.beginTransaction()
                try { val r = body.call(); db.setTransactionSuccessful(); return r } finally { db.endTransaction() }
            }
        }
        val s: SecurityStore = SupportSqliteStores.create(db, runner)
        s.inTransaction { t ->
            t.writeRelationship(rel(1))
            (t as SqliteStoreTransaction).sql.insert("INSERT INTO app (x) VALUES (?)", arrayOf(5L))
        }
        try {
            s.inTransaction { t ->
                t.writeRelationship(rel(2))
                (t as SqliteStoreTransaction).sql.insert("INSERT INTO app (x) VALUES (?)", arrayOf(6L))
                throw IllegalStateException("app failure")
            }
            fail()
        } catch (_: IllegalStateException) {}
        s.inTransaction { t -> assertNotNull(t.readRelationship(b(32, 1))); assertNull(t.readRelationship(b(32, 2))) }
        db.query("SELECT COUNT(*) FROM app").use { c -> c.moveToFirst(); assertEquals(1, c.getInt(0)) }
        assertTrue(runs >= 4)
        // a runner that does not open a transaction is detected
        val broken = SupportSqliteStores.create(db, object : TransactionRunner {
            override fun <T> runInTransaction(body: Callable<T>): T = body.call()
        }.let { r -> object : TransactionRunner {
            var first = true
            override fun <T> runInTransaction(body: Callable<T>): T = if (first) { first = false; runner.runInTransaction(body) } else r.runInTransaction(body)
        } })
        try { broken.inTransaction { }; fail() } catch (e: StoreException) { assertEquals(StoreException.Kind.UNAVAILABLE, e.kind) }
        helper.close()
    }

    @Test fun oneActiveRelationshipPerPeerEnforcedByIndex() {
        store.inTransaction { it.writeRelationship(rel(1)) }
        val other = RelationshipRecord(b(32, 2), b(32, 101), b(32, 1), b(32, 2), "ctx", "hpke-ed25519.v1", Role.RESPONDER, RelationshipState.ACTIVE, 7, 0)
        try { store.inTransaction { it.writeRelationship(other) }; fail() } catch (e: StoreException) { /* unique partial index */ }
        store.inTransaction { t -> t.writeRelationship(rel(1).revoked(9)); t.writeRelationship(other) } // replacement order
        store.inTransaction { t -> assertEquals(1, t.listRelationships().count { it.state == RelationshipState.ACTIVE }) }
    }

    @Test fun idListPacking() {
        val ids = listOf(b(32, 1), ByteArray(0), b(3, 9))
        val back = AndroidSqliteSecurityStore.unpackIds(AndroidSqliteSecurityStore.packIds(ids))
        assertEquals(3, back.size); assertArrayEquals(b(3, 9), back[2])
        try { AndroidSqliteSecurityStore.unpackIds(byteArrayOf(0, 5, 1)); fail() } catch (_: StoreException) {}
    }
}
