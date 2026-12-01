package us.voidpoint.arqs.e2ee.android

import android.content.Context
import android.database.sqlite.SQLiteConstraintException
import android.database.sqlite.SQLiteDatabase
import androidx.test.core.app.ApplicationProvider
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import us.voidpoint.arqs.e2ee.AcceptanceHandler
import us.voidpoint.arqs.e2ee.ApplicationContext
import us.voidpoint.arqs.e2ee.E2ee
import us.voidpoint.arqs.e2ee.E2eeConfig
import us.voidpoint.arqs.e2ee.E2eeException
import us.voidpoint.arqs.e2ee.ErrorCategory
import us.voidpoint.arqs.e2ee.InspectedInvitation
import us.voidpoint.arqs.e2ee.InspectedResponse
import us.voidpoint.arqs.e2ee.PairingApproval
import us.voidpoint.arqs.e2ee.ReceiveOutcome
import us.voidpoint.arqs.e2ee.RelationshipId
import us.voidpoint.arqs.e2ee.android.AndroidSqliteSecurityStore.KeyState
import us.voidpoint.arqs.e2ee.android.testkit.FakeClock
import us.voidpoint.arqs.e2ee.android.testkit.SoftwareKeySource
import us.voidpoint.arqs.e2ee.codec.WireCodec
import us.voidpoint.arqs.e2ee.store.IdentityRecord
import us.voidpoint.arqs.e2ee.store.StoreException
import java.io.File
import java.util.UUID
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** Regression tests for the fixes of review findings AR-01..AR-08 (AND-14..AND-21). */
@RunWith(RobolectricTestRunner::class)
class ReviewFixesJvmTest {
    private val ctx: Context = ApplicationProvider.getApplicationContext()
    private val src = SoftwareKeySource()
    private val clock = FakeClock()
    private val config = E2eeConfig.defaults()
    private val appCtx = ApplicationContext.of("us.voidpoint.arqs.e2ee.android.fixes")
    private val closers = ArrayList<() -> Unit>()
    private val files = ArrayList<File>()

    @After fun cleanup() {
        for (c in closers.reversed()) runCatching { c() }
        for (f in files) for (s in listOf("", "-journal", "-wal", "-shm")) File(f.path + s).delete()
    }

    private fun uid() = UUID.randomUUID().toString().replace("-", "").take(10)
    private fun protector(ns: String = "fx${uid()}") = AndroidKeystoreKeyProtector(ns, KeystorePolicy.defaults(), src)

    private fun standalone(name: String = "fx${uid()}"): AndroidSqliteSecurityStore =
        AndroidSqliteSecurityStore.openStandalone(ctx, name).also { s ->
            closers += { s.close() }
            files += File(AndroidSqliteSecurityStore.standaloneDirectory(ctx), "$name.db")
        }

    private fun reopen(s: AndroidSqliteSecurityStore): AndroidSqliteSecurityStore {
        s.close()
        return AndroidSqliteSecurityStore.openStandalone(s.databaseFile!!).also { n -> closers += { n.close() } }
    }

    private fun pair(a: E2ee, b: E2ee): RelationshipId {
        val inv = a.createInvitation()
        val seen = b.inspect(inv.text()) as InspectedInvitation
        val acc = b.acceptInvitation(seen, PairingApproval.of(seen.peerIdentityId))
        val resp = a.inspect(acc.responseText()) as InspectedResponse
        return a.completePairing(resp, PairingApproval.of(resp.peerIdentityId)).relationshipId
    }

    private fun registry(s: AndroidSqliteSecurityStore) = s.keyRegistrySnapshot().keys.associate { it.alias to it.state }

    private fun loadFailure(s: AndroidSqliteSecurityStore, p: AndroidKeystoreKeyProtector): IdentityLoadException {
        try { AndroidE2ee.load(s, p, config, clock) } catch (e: IdentityLoadException) { return e }
        fail("load unexpectedly succeeded"); throw AssertionError()
    }

    // ------------------------------------------------------------------ AR-01

    /** Framework-database mode (default runner): a caught nested failure is detected, never ACCEPTED. */
    @Test fun ar01_frameworkModeSilentRollbackIsTransientAndRetrySucceeds() {
        val f = File(AndroidSqliteSecurityStore.standaloneDirectory(ctx).also { it.mkdirs() }, "fw${uid()}.db"); files += f
        val db = SQLiteDatabase.openOrCreateDatabase(f, null); closers += { db.close() }
        db.execSQL("CREATE TABLE ops (id TEXT PRIMARY KEY NOT NULL)")
        db.execSQL("INSERT INTO ops (id) VALUES ('x')")
        val store = AndroidSqliteSecurityStore.forFrameworkDatabase(db)
        val b = AndroidE2ee.initialize(store, protector(), appCtx, config, clock)
        val a = AndroidE2ee.initialize(standalone(), protector(), appCtx, config, clock)
        val rid = pair(a, b)
        val env = a.seal(rid, "m".toByteArray()).envelopeBytes()
        val swallowing = AcceptanceHandler { _, _ ->
            db.beginTransaction()
            try { db.execSQL("INSERT INTO ops (id) VALUES ('x')"); db.setTransactionSuccessful() } catch (_: SQLiteConstraintException) {
            } finally { db.endTransaction() }
        }
        val r = b.acceptVerified(b.open(env).verifiedMessage!!, swallowing)
        assertEquals(ReceiveOutcome.TRANSIENT, r.outcome)
        assertEquals(ErrorCategory.STORAGE_FAILURE, r.category)
        assertTrue((r.failureCause as StoreException).message!!.contains("silently rolled back"))
        // carrier did not ACK: redelivery with a well-behaved handler is ACCEPTED exactly once
        assertEquals(ReceiveOutcome.ACCEPTED, b.acceptVerified(b.open(env).verifiedMessage!!, AcceptanceHandler { _, _ -> }).outcome)
        assertEquals(ReceiveOutcome.DUPLICATE, b.acceptVerified(b.open(env).verifiedMessage!!, AcceptanceHandler { _, _ -> }).outcome)
        // no commit tokens left behind
        assertEquals(0, db.rawQuery("SELECT COUNT(*) FROM arqs_e2ee_commit_token", null).use { it.moveToFirst(); it.getInt(0) })
    }

    /** Store level: any writing transaction whose runner silently rolled back throws UNAVAILABLE. */
    @Test fun ar01_storeDetectsRunnerThatDoesNotCommit() {
        val f = File(AndroidSqliteSecurityStore.standaloneDirectory(ctx).also { it.mkdirs() }, "nc${uid()}.db"); files += f
        val db = SQLiteDatabase.openOrCreateDatabase(f, null); closers += { db.close() }
        var commit = true
        val runner = object : TransactionRunner {
            override fun <T> runInTransaction(body: Callable<T>): T {
                db.beginTransaction()
                try { val r = body.call(); if (commit) db.setTransactionSuccessful(); return r } finally { db.endTransaction() }
            }
        }
        val store = AndroidSqliteSecurityStore.forFrameworkDatabase(db, runner)
        commit = false
        // read-only transactions are unaffected (nothing to lose)
        assertNull(store.inTransaction { it.readIdentity() })
        try {
            store.inTransaction { it.writeClock(us.voidpoint.arqs.e2ee.store.ClockRecord(1, 0, false)) }
            fail("silent rollback not detected")
        } catch (e: StoreException) { assertEquals(StoreException.Kind.UNAVAILABLE, e.kind) }
        commit = true
        assertNull(store.inTransaction { it.readClock() })
    }

    // ------------------------------------------------------------------ AR-02

    @Test fun ar02_resetJournalIsAppendOnlyAndDeliveredInOrder() {
        val a = AndroidE2ee.initialize(standalone(), protector(), appCtx, config, clock)
        val bStore = standalone(); val bProt = protector()
        val b0 = AndroidE2ee.initialize(bStore, bProt, appCtx, config, clock)
        val rid1 = pair(a, b0)
        val b1 = try { AndroidE2ee.reset(bStore, bProt, appCtx, { throw IllegalStateException("die 1") }, config, clock); null }
            catch (_: IllegalStateException) { AndroidE2ee.load(bStore, bProt, config, clock) }!!
        val a2 = AndroidE2ee.initialize(standalone(), protector(), appCtx, config, clock)
        val rid2 = pair(a2, b1)
        try { AndroidE2ee.reset(bStore, bProt, appCtx, { throw IllegalStateException("die 2") }, config, clock); fail() } catch (_: IllegalStateException) {}
        val b2 = AndroidE2ee.load(bStore, bProt, config, clock)

        // a listener failure during redelivery keeps the notice
        try { AndroidE2ee.deliverPendingResetNotification(bStore) { throw IllegalStateException("again") }; fail() } catch (_: IllegalStateException) {}
        val got = ArrayList<ResetNotification>()
        assertTrue(AndroidE2ee.deliverPendingResetNotification(reopen(bStore)) { got += it })
        assertEquals(2, got.size)
        assertEquals(listOf(rid1), got[0].revokedRelationships)
        assertEquals(b0.identityId, got[0].oldIdentityId); assertEquals(b1.identityId, got[0].newIdentityId)
        assertEquals(listOf(rid2), got[1].revokedRelationships)
        assertEquals(b1.identityId, got[1].oldIdentityId); assertEquals(b2.identityId, got[1].newIdentityId)
    }

    // ------------------------------------------------------------------ AR-03 / AR-04

    @Test fun ar03_namespaceIsPinnedPerStore() {
        val s = standalone()
        AndroidE2ee.initialize(s, protector("pinA${uid()}"), appCtx, config, clock)
        val wrong = protector("pinB${uid()}")
        try { AndroidE2ee.load(s, wrong, config, clock); fail() } catch (e: IdentityLoadException) {
            assertEquals(ErrorCategory.INVALID_ARGUMENT, e.category); assertFalse(e.isTransient)
        }
        try { AndroidE2ee.reset(s, wrong, appCtx, { }, config, clock); fail() } catch (e: E2eeException) {
            assertEquals(ErrorCategory.INVALID_ARGUMENT, e.category)
        }
        try { AndroidE2ee.pruneUnusedKeys(s, wrong, clock); fail() } catch (e: E2eeException) {
            assertEquals(ErrorCategory.INVALID_ARGUMENT, e.category)
        }
        assertTrue(wrong.aliases().isEmpty()) // refused before any key was generated
    }

    @Test fun ar03_pruneIsNoOpWhenIdentityKeyIsOutsideNamespace() {
        val s = standalone(); val p = protector()
        AndroidE2ee.initialize(s, p, appCtx, config, clock)
        AndroidE2ee.reset(s, p, appCtx, { }, config, clock)
        // replace the blob with one from a foreign namespace (e.g. a restored or hand-edited record)
        val foreign = protector().wrap(ByteArray(65), ByteArray(1))
        s.inTransaction { t -> val r = t.readIdentity()!!
            t.writeIdentity(IdentityRecord(r.context, r.x25519Public, r.ed25519Public, foreign, r.createdAtMillis)) }
        val before = p.aliases()
        assertTrue(AndroidE2ee.pruneUnusedKeys(s, p, clock).isEmpty())
        assertEquals(before, p.aliases())
    }

    @Test fun ar04_registryLifecycle() {
        val s = standalone(); val p = protector()
        AndroidE2ee.initialize(s, p, appCtx, config, clock)
        val a1 = p.aliasOf(s.inTransaction { it.readIdentity()!!.protectedPrivateKeys })!!
        assertEquals(mapOf(a1 to KeyState.ACTIVE), registry(s))
        AndroidE2ee.reset(s, p, appCtx, { }, config, clock)
        val a2 = p.aliasOf(s.inTransaction { it.readIdentity()!!.protectedPrivateKeys })!!
        assertNotEquals(a1, a2)
        assertEquals("RETIRED key deleted and forgotten", mapOf(a2 to KeyState.ACTIVE), registry(s))
        assertEquals(listOf(a2), p.aliases())

        // a failed reset (Keystore down) leaves no PENDING entry behind
        src.unavailable = true
        try { AndroidE2ee.reset(s, p, appCtx, { }, config, clock); fail() } catch (_: E2eeException) {}
        src.unavailable = false
        assertEquals(mapOf(a2 to KeyState.ACTIVE), registry(s))

        // a crashed initialize/reset in ANOTHER process: key reserved + generated, never committed
        val orphan = p.aliasOf(p.wrapReserving(ByteArray(65), ByteArray(1)) { s.reserveKeyAlias(it, clock.wallMillis()) })!!
        assertEquals(KeyState.PENDING, registry(s)[orphan])
        assertTrue("young PENDING keys may still be committed: kept", AndroidE2ee.pruneUnusedKeys(s, p, clock).isEmpty())
        assertTrue(p.aliases().contains(orphan))
        clock.advance(AndroidE2ee.PENDING_KEY_ABANDON_MILLIS)
        assertEquals(listOf(orphan), AndroidE2ee.pruneUnusedKeys(s, p, clock))
        assertEquals(listOf(a2), p.aliases())
        AndroidE2ee.load(s, p, config, clock)

        // unregistered keys of the namespace (another store / pre-registry v1) are never touched
        val stranger = p.aliasOf(p.wrap(ByteArray(65), ByteArray(1)))!!
        clock.advance(AndroidE2ee.PENDING_KEY_ABANDON_MILLIS * 2)
        assertTrue(AndroidE2ee.pruneUnusedKeys(s, p, clock).isEmpty())
        assertTrue(p.aliases().contains(stranger))
    }

    /** In-process: concurrent resets on one store are serialized by the namespace lock; the result loads. */
    @Test fun ar04_concurrentInProcessResetsAreSerialized() {
        val s = standalone(); val p = protector()
        AndroidE2ee.initialize(s, p, appCtx, config, clock)
        val pool = Executors.newFixedThreadPool(4)
        val go = CountDownLatch(1)
        val delivered = java.util.concurrent.atomic.AtomicInteger()
        val futures = (1..4).map { pool.submit(Callable { go.await(); AndroidE2ee.reset(s, p, appCtx, { delivered.incrementAndGet() }, config, clock) }) }
        go.countDown()
        futures.forEach { it.get(60, TimeUnit.SECONDS) }
        pool.shutdown()
        val e = AndroidE2ee.load(s, p, config, clock)
        val alias = p.aliasOf(s.inTransaction { it.readIdentity()!!.protectedPrivateKeys })!!
        assertEquals(listOf(alias), p.aliases())
        assertEquals(mapOf(alias to KeyState.ACTIVE), registry(s))
        assertEquals(4, delivered.get())
        assertTrue("delivered notices are removed", s.readResetNotices().isEmpty())
        assertTrue(e.relationships().isEmpty())
    }

    // ------------------------------------------------------------------ AR-05

    @Test fun ar05_nullLookupIsTransientUntilConfirmedAcrossRestarts() {
        var s = standalone(); val p = protector()
        AndroidE2ee.initialize(s, p, appCtx, config, clock)
        src.lookupReturnsNull = true // busy daemon answers "not found"; the key still exists
        repeat(AndroidE2ee.KEY_MISSING_OBSERVATIONS + 2) {
            val e = loadFailure(s, p) // many quick observations, span not reached: never KEY_MISSING
            assertEquals(KeystoreKeyException.Reason.KEYSTORE_UNAVAILABLE, e.keyFailure!!.reason)
            assertTrue(e.isTransient)
            s = reopen(s)
        }
        src.lookupReturnsNull = false
        AndroidE2ee.load(s, p, config, clock) // success clears the observations
        assertNull(s.readAttr("obs.key_missing"))

        src.lookupReturnsNull = true
        for (i in 1 until AndroidE2ee.KEY_MISSING_OBSERVATIONS) {
            val e = loadFailure(s, p)
            assertTrue("observation $i must stay transient", e.isTransient)
            assertTrue(e.keyFailure!!.keyNotFound)
            clock.advance(AndroidE2ee.KEY_MISSING_MIN_SPAN_MILLIS)
            s = reopen(s) // persisted across process starts
        }
        val confirmed = loadFailure(s, p)
        assertEquals(KeystoreKeyException.Reason.KEY_MISSING, confirmed.keyFailure!!.reason)
        assertEquals(ErrorCategory.IDENTITY_UNAVAILABLE, confirmed.category)
        assertFalse(confirmed.isTransient)
        // and the key was never touched or regenerated
        src.lookupReturnsNull = false
        AndroidE2ee.load(s, p, config, clock)
    }

    // ------------------------------------------------------------------ AR-06

    @Test fun ar06_authRequiredWhileUnlockedEscalatesToSuspected() {
        val s = standalone(); val p = protector()
        AndroidE2ee.initialize(s, p, appCtx, config, clock)
        src.authRequired = true
        // locked device: ordinary transient USER_AUTHENTICATION_REQUIRED, never escalates
        src.unlocked = false
        repeat(AndroidE2ee.AUTH_SUSPECT_OBSERVATIONS + 1) {
            assertEquals(KeystoreKeyException.Reason.USER_AUTHENTICATION_REQUIRED, loadFailure(s, p).keyFailure!!.reason)
            clock.advance(AndroidE2ee.AUTH_SUSPECT_MIN_SPAN_MILLIS)
        }
        src.unlocked = true
        for (i in 1 until AndroidE2ee.AUTH_SUSPECT_OBSERVATIONS) {
            val e = loadFailure(s, p)
            assertEquals(KeystoreKeyException.Reason.USER_AUTHENTICATION_REQUIRED, e.keyFailure!!.reason)
            assertTrue(e.keyFailure!!.authRequiredWhileUnlocked)
            clock.advance(AndroidE2ee.AUTH_SUSPECT_MIN_SPAN_MILLIS / 4 + 1)
        }
        val e = loadFailure(s, p)
        assertEquals(KeystoreKeyException.Reason.KEY_INVALIDATION_SUSPECTED, e.keyFailure!!.reason)
        assertEquals(ErrorCategory.KEY_UNAVAILABLE, e.category)
        // a successful authentication (load) clears the suspicion
        src.authRequired = false
        AndroidE2ee.load(s, p, config, clock)
        src.authRequired = true
        assertEquals(KeystoreKeyException.Reason.USER_AUTHENTICATION_REQUIRED, loadFailure(s, p).keyFailure!!.reason)
    }

    // ------------------------------------------------------------------ schema v1 -> v2 migration

    @Test fun migratesV1StorePreservingCommittedResetJournal() {
        val name = "v1${uid()}"
        val f = File(AndroidSqliteSecurityStore.standaloneDirectory(ctx).also { it.mkdirs() }, "$name.db"); files += f
        val p = protector()
        // A v2 store with an identity, downgraded to the v1 layout with a committed reset journal.
        var s = AndroidSqliteSecurityStore.openStandalone(f)
        val e = AndroidE2ee.initialize(s, p, appCtx, config, clock)
        val alias = p.aliasOf(s.inTransaction { it.readIdentity()!!.protectedPrivateKeys })!!
        s.close()
        SQLiteDatabase.openDatabase(f.path, null, 0).use { db ->
            for (t in listOf("commit_token", "key_registry", "attr", "reset_notice")) db.execSQL("DROP TABLE arqs_e2ee_$t")
            db.execSQL("CREATE TABLE arqs_e2ee_reset_journal (id INTEGER PRIMARY KEY CHECK (id = 1), old_identity_id BLOB NOT NULL, relationships BLOB NOT NULL, created_ms INTEGER NOT NULL)")
            db.execSQL("INSERT INTO arqs_e2ee_reset_journal VALUES (1, ?, ?, 5)", arrayOf<Any>(ByteArray(32) { 7 }, AndroidSqliteSecurityStore.packIds(listOf(ByteArray(32) { 9 }))))
            db.execSQL("UPDATE arqs_e2ee_meta SET v = 1 WHERE k = 'schema_version'")
        }
        s = AndroidSqliteSecurityStore.openStandalone(f).also { n -> closers += { n.close() } }
        assertEquals(mapOf(alias to KeyState.ACTIVE), registry(s))
        val got = ArrayList<ResetNotification>()
        assertTrue(AndroidE2ee.deliverPendingResetNotification(s) { got += it })
        assertArrayEquals(ByteArray(32) { 9 }, got.single().revokedRelationships.single().toByteArray())
        assertEquals(e.identityId, got.single().newIdentityId)
        s.inTransaction { t ->
            val sql = (t as SqliteStoreTransaction).sql
            assertEquals(3L, sql.query("SELECT v FROM arqs_e2ee_meta WHERE k = 'schema_version'", emptyArray()).use { it.moveToFirst(); it.getLong(0) })
            assertFalse(sql.query("SELECT name FROM sqlite_master WHERE name = 'arqs_e2ee_reset_journal'", emptyArray()).use { it.moveToFirst() })
        }
        assertEquals(e.identityId.toByteArray().toList(), WireCodec.identityId(
            s.inTransaction { it.readIdentity()!!.x25519Public }, s.inTransaction { it.readIdentity()!!.ed25519Public }).toList())
        AndroidE2ee.load(s, p, config, clock)
    }
}

/** AR-07 on a real API 26 framework (Robolectric): unlockedDeviceRequired is refused, not ignored. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [26])
class UnlockedDeviceRequiredApi26JvmTest {
    @Test fun refusedBelowApi28() {
        val pol = KeystorePolicy.builder().unlockedDeviceRequired(true).build()
        try { AndroidKeystoreKeyProtector.create("ns", pol); fail() } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("API 28"))
        }
        val ctx: Context = ApplicationProvider.getApplicationContext()
        try { AndroidKeystoreKeyProtector.create(ctx, "ns", pol); fail() } catch (_: IllegalArgumentException) {}
        AndroidKeystoreKeyProtector.create("ns", KeystorePolicy.defaults()) // other policies still work
    }
}
