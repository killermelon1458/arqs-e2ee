package us.voidpoint.arqs.e2ee.android.testkit

import android.content.Context
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import us.voidpoint.arqs.e2ee.ApplicationContext
import us.voidpoint.arqs.e2ee.E2ee
import us.voidpoint.arqs.e2ee.E2eeConfig
import us.voidpoint.arqs.e2ee.E2eeException
import us.voidpoint.arqs.e2ee.ErrorCategory
import us.voidpoint.arqs.e2ee.InspectedInvitation
import us.voidpoint.arqs.e2ee.InspectedResponse
import us.voidpoint.arqs.e2ee.OpenResult
import us.voidpoint.arqs.e2ee.PairingApproval
import us.voidpoint.arqs.e2ee.ReceiveOutcome
import us.voidpoint.arqs.e2ee.RelationshipId
import us.voidpoint.arqs.e2ee.android.AndroidE2ee
import us.voidpoint.arqs.e2ee.android.AndroidKeystoreKeyProtector
import us.voidpoint.arqs.e2ee.android.AndroidSqliteSecurityStore
import us.voidpoint.arqs.e2ee.android.IdentityLoadException
import us.voidpoint.arqs.e2ee.android.KeystoreKeyException
import us.voidpoint.arqs.e2ee.android.ResetNotification
import us.voidpoint.arqs.e2ee.android.SqliteStoreTransaction
import java.io.File
import java.util.Collections
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * TEST-ONLY end-to-end scenarios over the adapter's production classes, shared by the JVM
 * (software key source) and instrumented (Android Keystore) suites.
 */
class Scenarios(
    private val context: Context,
    /** Creates a protector for a fresh namespace. */
    private val protectorFor: (String) -> AndroidKeystoreKeyProtector,
) {
    val appContext: ApplicationContext = ApplicationContext.of("us.voidpoint.arqs.e2ee.android.test")
    private val clock = FakeClock()
    private val config = E2eeConfig.defaults()
    private val parties = ArrayList<Party>()

    inner class Party(val name: String) {
        val file = File(AndroidSqliteSecurityStore.standaloneDirectory(context), "$name.db")
        var store: AndroidSqliteSecurityStore = AndroidSqliteSecurityStore.openStandalone(context, name)
        val protector: AndroidKeystoreKeyProtector = protectorFor(name.replace(Regex("[^A-Za-z0-9_-]"), "").takeLast(32))
        var e2ee: E2ee = AndroidE2ee.initialize(store, protector, appContext, config, clock)

        fun reopen() {
            store.close()
            store = AndroidSqliteSecurityStore.openStandalone(context, name)
            e2ee = AndroidE2ee.load(store, protector, config, clock)
        }

        fun inboxCount(): Long = store.inTransaction { t ->
            val sql = (t as SqliteStoreTransaction).sql
            sql.execute(TestInboxTable.CREATE, emptyArray())
            sql.query("SELECT COUNT(*) FROM app_inbox", emptyArray()).use { c -> c.moveToFirst(); c.getLong(0) }
        }

        fun blob(): ByteArray = store.inTransaction { it.readIdentity()!!.protectedPrivateKeys }
    }

    fun party(prefix: String): Party = Party(prefix + UUID.randomUUID().toString().replace("-", "").take(12)).also { parties += it }

    fun cleanup() {
        for (p in parties) {
            try { p.store.close() } catch (_: Exception) {}
            // test namespaces are unique per party: delete every key of it
            runCatching { for (a in p.protector.aliases()) runCatching { p.protector.deleteAlias(a) } }
            for (s in listOf("", "-journal", "-wal", "-shm")) File(p.file.path + s).delete()
        }
        parties.clear()
    }

    /** A pairs with B (A initiates); returns A's relationship ID. */
    fun pair(a: Party, b: Party): RelationshipId {
        val inv = a.e2ee.createInvitation()
        val seen = b.e2ee.inspect(inv.text()) as InspectedInvitation
        val acc = b.e2ee.acceptInvitation(seen, PairingApproval.of(seen.peerIdentityId))
        val resp = a.e2ee.inspect(acc.responseText()) as InspectedResponse
        val done = a.e2ee.completePairing(resp, PairingApproval.of(resp.peerIdentityId))
        assertEquals(done.relationshipId, acc.relationshipId)
        return done.relationshipId
    }

    // ------------------------------------------------------------------ scenarios

    fun pairingAndMessagingRoundTrip() {
        val a = party("rtA"); val b = party("rtB")
        val rid = pair(a, b)
        for ((from, to) in listOf(a to b, b to a)) {
            val payload = ByteArray(1000) { (it * 7).toByte() }
            val sealed = from.e2ee.seal(rid, payload)
            val r = to.e2ee.open(sealed.envelopeBytes())
            assertEquals(OpenResult.Status.VERIFIED, r.status)
            assertArrayEquals(payload, r.verifiedMessage!!.payload())
            assertEquals(ReceiveOutcome.ACCEPTED, to.e2ee.acceptVerified(r.verifiedMessage!!, TestInboxTable.handler()).outcome)
            val again = to.e2ee.open(sealed.envelopeBytes()).verifiedMessage!!
            assertEquals(ReceiveOutcome.DUPLICATE, to.e2ee.acceptVerified(again, TestInboxTable.handler()).outcome)
            // a fresh HPKE encryption of a different message to the same peer is new
            val empty = from.e2ee.seal(rid, ByteArray(0))
            assertEquals(ReceiveOutcome.ACCEPTED, to.e2ee.acceptVerified(to.e2ee.open(empty.envelopeBytes()).verifiedMessage!!, TestInboxTable.handler()).outcome)
        }
        assertEquals(2L, a.inboxCount()); assertEquals(2L, b.inboxCount())
        // tampered envelope bytes never verify
        val env = a.e2ee.seal(rid, "x".toByteArray()).envelopeBytes()
        for (i in listOf(5, env.size / 2, env.size - 1)) {
            val t = env.copyOf(); t[i] = (t[i].toInt() xor 1).toByte()
            assertEquals(OpenResult.Status.PERMANENT_REJECT, b.e2ee.open(t).status)
        }
    }

    fun handlerFailureRollsBackReplayAndInbox() {
        val a = party("hfA"); val b = party("hfB")
        val rid = pair(a, b)
        val env = a.e2ee.seal(rid, "payload".toByteArray()).envelopeBytes()
        val v = b.e2ee.open(env).verifiedMessage!!
        val failed = b.e2ee.acceptVerified(v, TestInboxTable.handler(failWith = IllegalStateException("app crash before commit")))
        assertEquals(ReceiveOutcome.TRANSIENT, failed.outcome)
        assertEquals(ErrorCategory.APPLICATION_FAILURE, failed.category)
        assertEquals(0L, b.inboxCount())
        assertEquals(0L, b.store.inTransaction { it.countReplays() })
        // the retry after the "crash" is still eligible
        assertEquals(ReceiveOutcome.ACCEPTED, b.e2ee.acceptVerified(b.e2ee.open(env).verifiedMessage!!, TestInboxTable.handler()).outcome)
        assertEquals(1L, b.inboxCount())
    }

    fun concurrentAcceptanceIsExactlyOnce(threads: Int = 8) {
        val a = party("ccA"); val b = party("ccB")
        val rid = pair(a, b)
        val env = a.e2ee.seal(rid, "same".toByteArray()).envelopeBytes()
        // the same logical message delivered concurrently, also as a re-encryption is impossible here,
        // so use the identical envelope (hostile duplicate delivery)
        val pool = Executors.newFixedThreadPool(threads)
        val start = CountDownLatch(1)
        val outcomes = Collections.synchronizedList(ArrayList<ReceiveOutcome>())
        repeat(threads) {
            pool.execute {
                start.await()
                val v = b.e2ee.open(env).verifiedMessage!!
                outcomes += b.e2ee.acceptVerified(v, TestInboxTable.handler()).outcome
            }
        }
        start.countDown(); pool.shutdown(); assertTrue(pool.awaitTermination(120, TimeUnit.SECONDS))
        assertEquals(threads, outcomes.size)
        assertEquals(1, outcomes.count { it == ReceiveOutcome.ACCEPTED })
        assertEquals(threads - 1, outcomes.count { it == ReceiveOutcome.DUPLICATE })
        assertEquals(1L, b.inboxCount())
        // distinct messages accepted concurrently are all ACCEPTED
        val envs = (0 until threads).map { a.e2ee.seal(rid, byteArrayOf(it.toByte())).envelopeBytes() }
        val pool2 = Executors.newFixedThreadPool(threads)
        val res = Collections.synchronizedList(ArrayList<ReceiveOutcome>())
        for (e in envs) pool2.execute { res += b.e2ee.acceptVerified(b.e2ee.open(e).verifiedMessage!!, TestInboxTable.handler()).outcome }
        pool2.shutdown(); assertTrue(pool2.awaitTermination(120, TimeUnit.SECONDS))
        assertEquals(List(threads) { ReceiveOutcome.ACCEPTED }, res.toList())
        assertEquals(1L + threads, b.inboxCount())
        assertEquals(1L + threads, b.store.inTransaction { it.countReplays() })
    }

    fun revocationBlocksPendingVerifiedMessage() {
        val a = party("rvA"); val b = party("rvB")
        val rid = pair(a, b)
        val v = b.e2ee.open(a.e2ee.seal(rid, "late".toByteArray()).envelopeBytes()).verifiedMessage!!
        assertTrue(b.e2ee.revokeRelationship(rid))
        val r = b.e2ee.acceptVerified(v, TestInboxTable.handler())
        assertEquals(ReceiveOutcome.PERMANENT_REJECT, r.outcome)
        assertEquals(ErrorCategory.PEER_REVOKED, r.category)
        assertEquals(0L, b.inboxCount())
        try { b.e2ee.seal(rid, ByteArray(1)); fail() } catch (e: E2eeException) { /* no sealing on revoked */ }
    }

    fun restartPersistence() {
        val a = party("rsA"); val b = party("rsB")
        val rid = pair(a, b)
        val env = a.e2ee.seal(rid, "persist".toByteArray()).envelopeBytes()
        assertEquals(ReceiveOutcome.ACCEPTED, b.e2ee.acceptVerified(b.e2ee.open(env).verifiedMessage!!, TestInboxTable.handler()).outcome)
        val idBefore = b.e2ee.identityId
        val blobBefore = b.blob()
        b.reopen(); a.reopen()
        assertEquals(idBefore, b.e2ee.identityId)
        assertArrayEquals(blobBefore, b.blob())
        assertEquals(1, b.e2ee.relationships().count { it.relationshipId == rid })
        assertEquals(ReceiveOutcome.DUPLICATE, b.e2ee.acceptVerified(b.e2ee.open(env).verifiedMessage!!, TestInboxTable.handler()).outcome)
        val env2 = a.e2ee.seal(rid, "after restart".toByteArray()).envelopeBytes()
        assertEquals(ReceiveOutcome.ACCEPTED, b.e2ee.acceptVerified(b.e2ee.open(env2).verifiedMessage!!, TestInboxTable.handler()).outcome)
        assertEquals(2L, b.inboxCount())
    }

    fun resetDisablesOldRelationshipsAndNotifies() {
        val a = party("reA"); val b = party("reB")
        val rid = pair(a, b)
        val oldId = b.e2ee.identityId
        val oldAlias = b.protector.aliasOf(b.blob())!!
        val got = ArrayList<ResetNotification>()
        val fresh = AndroidE2ee.reset(b.store, b.protector, appContext, { got += it }, config, clock)
        b.e2ee = fresh
        assertEquals(1, got.size)
        assertEquals(listOf(rid), got[0].revokedRelationships)
        assertEquals(oldId, got[0].oldIdentityId)
        assertNotEquals(oldId, fresh.identityId)
        assertTrue(fresh.relationships().isEmpty())
        try { fresh.seal(rid, ByteArray(1)); fail() } catch (e: E2eeException) { /* old relationship gone */ }
        // old peer's messages are rejected after reset (wrong recipient identity)
        val stale = a.e2ee.seal(rid, "to old identity".toByteArray()).envelopeBytes()
        assertEquals(OpenResult.Status.PERMANENT_REJECT, fresh.open(stale).status)
        // a new wrapping key protects the new identity; the old key was deleted
        val newAlias = b.protector.aliasOf(b.blob())!!
        assertNotEquals(oldAlias, newAlias)
        assertEquals(listOf(newAlias), b.protector.aliases())
        assertFalse(AndroidE2ee.deliverPendingResetNotification(b.store) { fail("no pending notification") })
        b.reopen()
        assertEquals(fresh.identityId, b.e2ee.identityId)
        // re-pairing works
        pair(a, b)
    }

    fun resetNotificationIsRedeliveredAfterListenerFailure() {
        val a = party("rnA"); val b = party("rnB")
        val rid = pair(a, b)
        try {
            AndroidE2ee.reset(b.store, b.protector, appContext, { throw IllegalStateException("process died") }, config, clock)
            fail()
        } catch (_: IllegalStateException) {}
        val got = ArrayList<ResetNotification>()
        assertTrue(AndroidE2ee.deliverPendingResetNotification(b.store) { got += it })
        assertEquals(listOf(rid), got.single().revokedRelationships)
        assertFalse(AndroidE2ee.deliverPendingResetNotification(b.store) { fail("delivered twice") })
        b.reopen() // the reset itself committed
        assertTrue(b.e2ee.relationships().isEmpty())
    }

    /**
     * Wrapping key deleted -> transient "not found" observations first (AR-05: a busy Keystore can
     * answer not-found), confirmed as explicit permanent KEY_MISSING after the persisted threshold
     * (also across store reopen); no key regenerated; state untouched.
     */
    fun deletedWrappingKeyIsExplicitAndNotRegenerated(deleteKey: (String) -> Unit) {
        val b = party("dkB")
        val blob = b.blob()
        val alias = b.protector.aliasOf(blob)!!
        b.store.close()
        deleteKey(alias)
        b.store = AndroidSqliteSecurityStore.openStandalone(context, b.name)
        for (i in 1 until AndroidE2ee.KEY_MISSING_OBSERVATIONS) {
            val u = expectLoadFailure(b)
            assertEquals(ErrorCategory.KEY_UNAVAILABLE, u.category)
            assertEquals(KeystoreKeyException.Reason.KEYSTORE_UNAVAILABLE, u.keyFailure?.reason)
            assertTrue(u.keyFailure!!.keyNotFound)
            assertTrue("unconfirmed missing key must be transient", u.isTransient)
            clock.advance(AndroidE2ee.KEY_MISSING_MIN_SPAN_MILLIS / 2 + 1)
            if (i == 1) { b.store.close(); b.store = AndroidSqliteSecurityStore.openStandalone(context, b.name) } // persisted
        }
        val e = expectLoadFailure(b)
        assertEquals(ErrorCategory.IDENTITY_UNAVAILABLE, e.category)
        assertEquals(KeystoreKeyException.Reason.KEY_MISSING, e.keyFailure?.reason)
        assertFalse(e.isTransient)
        assertTrue("no key may be regenerated", b.protector.aliases().isEmpty())
        assertArrayEquals("identity record untouched", blob, b.blob())
        try { E2ee.initialize(b.store, b.protector, appContext, config, clock); fail() } catch (x: E2eeException) {
            assertEquals(ErrorCategory.IDENTITY_ALREADY_EXISTS, x.category) // never silently replaced
        }
        // explicit recovery
        b.e2ee = AndroidE2ee.reset(b.store, b.protector, appContext, { }, config, clock)
        b.reopen()
    }

    /** Ciphertext/IV/tag/alias modified in the stored identity record -> TAMPERED (permanent). */
    fun tamperedStoredBlobIsDetected() {
        val b = party("tbB")
        val blob = b.blob()
        for (pos in listOf(blob.size - 1, blob.size - 20, 3 + (blob[1].toInt() and 0xff))) {
            val t = blob.copyOf(); t[pos] = (t[pos].toInt() xor 0x40).toByte()
            b.store.inTransaction { tx -> val r = tx.readIdentity()!!
                tx.writeIdentity(us.voidpoint.arqs.e2ee.store.IdentityRecord(r.context, r.x25519Public, r.ed25519Public, t, r.createdAtMillis)) }
            val e = expectLoadFailure(b)
            assertEquals(ErrorCategory.IDENTITY_UNAVAILABLE, e.category)
            assertEquals("pos $pos", KeystoreKeyException.Reason.TAMPERED, e.keyFailure?.reason)
        }
        // restoring the original blob loads again
        b.store.inTransaction { tx -> val r = tx.readIdentity()!!
            tx.writeIdentity(us.voidpoint.arqs.e2ee.store.IdentityRecord(r.context, r.x25519Public, r.ed25519Public, blob, r.createdAtMillis))
        }
        b.reopen()
        // the blob moved to a record with another context (associated data differs) -> TAMPERED
        b.store.inTransaction { tx -> val r = tx.readIdentity()!!
            tx.writeIdentity(us.voidpoint.arqs.e2ee.store.IdentityRecord("other.context", r.x25519Public, r.ed25519Public, blob, r.createdAtMillis)) }
        val e = expectLoadFailure(b)
        assertEquals(KeystoreKeyException.Reason.TAMPERED, e.keyFailure?.reason)
    }

    fun expectLoadFailure(p: Party): IdentityLoadException {
        try {
            AndroidE2ee.load(p.store, p.protector, config, clock)
        } catch (e: IdentityLoadException) {
            assertNotNull(e.cause)
            return e
        }
        fail("load unexpectedly succeeded"); throw AssertionError()
    }
}
