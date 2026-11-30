package us.voidpoint.arqs.e2ee.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import us.voidpoint.arqs.e2ee.android.testkit.Scenarios
import us.voidpoint.arqs.e2ee.store.KeyUnavailableException
import java.security.KeyStore
import javax.crypto.SecretKey

/** Real Android Keystore: wrap/unwrap, tamper, deletion, restart, and the engine scenarios. */
@RunWith(AndroidJUnit4::class)
class KeystoreDeviceTest {
    private val created = ArrayList<AndroidKeystoreKeyProtector>()
    private val s = Scenarios(DeviceSupport.context) { ns -> AndroidKeystoreKeyProtector.create(DeviceSupport.namespace("k$ns".take(20))).also { created += it } }

    @After fun cleanup() {
        s.cleanup()
        val ks = KeyStore.getInstance("AndroidKeyStore"); ks.load(null)
        for (p in created) for (a in p.aliases()) ks.deleteEntry(a)
    }

    private fun protector(): AndroidKeystoreKeyProtector =
        AndroidKeystoreKeyProtector.create(DeviceSupport.namespace("direct")).also { created += it }

    private val secret = ByteArray(65) { (it * 3).toByte() }
    private val ad = "record-binding".toByteArray()

    private fun reasonOf(block: () -> Unit): KeystoreKeyException.Reason {
        try { block() } catch (e: KeyUnavailableException) {
            val k = e.cause as KeystoreKeyException
            assertEquals(k.reason.permanent, e.permanent)
            return k.reason
        }
        fail("expected failure"); throw AssertionError()
    }

    @Test fun wrapUnwrapWithNonExportableKeystoreKey() {
        val p = protector()
        val w1 = p.wrap(secret, ad); val w2 = p.wrap(secret, ad)
        assertArrayEquals(secret, p.unwrap(w1, ad)); assertArrayEquals(secret, p.unwrap(w2, ad))
        val b1 = AndroidKeystoreKeyProtector.Blob.parse(w1)!!; val b2 = AndroidKeystoreKeyProtector.Blob.parse(w2)!!
        assertFalse("provider-managed IV must be fresh", b1.iv.contentEquals(b2.iv))
        assertTrue(b1.alias != b2.alias)
        val ks = KeyStore.getInstance("AndroidKeyStore"); ks.load(null)
        val key = ks.getKey(b1.alias, null) as SecretKey
        assertNull("Keystore key material must not be exportable", key.encoded)
        val info = p.describeKey(w1)!!
        assertEquals(256, info.keySizeBits)
        assertFalse(info.userAuthenticationRequired)
        DeviceSupport.log("KEYINFO|$info")
        DeviceSupport.log("DEVICE|" + DeviceSupport.deviceSummary())
    }

    @Test fun tamperDetectionOnDevice() {
        val p = protector()
        val w = p.wrap(secret, ad)
        val b = AndroidKeystoreKeyProtector.Blob.parse(w)!!
        val ivStart = 2 + b.aliasBytes.size + 1
        var n = 0
        for (i in listOf(ivStart, ivStart + 11, ivStart + 12, w.size - 17, w.size - 16, w.size - 1)) {
            val t = w.copyOf(); t[i] = (t[i].toInt() xor 0x80).toByte()
            assertEquals("byte $i", KeystoreKeyException.Reason.TAMPERED, reasonOf { p.unwrap(t, ad) }); n++
        }
        assertEquals(KeystoreKeyException.Reason.TAMPERED, reasonOf { p.unwrap(w, ad + 1) })
        assertEquals(KeystoreKeyException.Reason.TAMPERED, reasonOf { p.unwrap(w.copyOf(w.size - 1), ad) })
        assertEquals(KeystoreKeyException.Reason.MALFORMED, reasonOf { p.unwrap(byteArrayOf(1), ad) })
        assertArrayEquals(secret, p.unwrap(w, ad))
        DeviceSupport.log("TAMPER|cases=${n + 3} all TAMPERED/MALFORMED")
    }

    @Test fun deletedKeyIsMissingAndNotRecreated() {
        val p = protector()
        val w = p.wrap(secret, ad)
        DeviceSupport.deleteKeystoreEntry(p.aliasOf(w)!!)
        // AR-05: the protector reports an UNCONFIRMED not-found (transient); AndroidE2ee.load confirms.
        assertEquals(KeystoreKeyException.Reason.KEYSTORE_UNAVAILABLE, reasonOf { p.unwrap(w, ad) })
        assertTrue(p.aliases().isEmpty())
        val again = try { p.unwrap(w, ad); null } catch (e: us.voidpoint.arqs.e2ee.store.KeyUnavailableException) { e.cause as KeystoreKeyException }
        assertTrue(again!!.keyNotFound)
    }

    @Test fun strongBoxPreferenceFallsBack() {
        val p = AndroidKeystoreKeyProtector.create(DeviceSupport.namespace("sb"), KeystorePolicy.builder().preferStrongBox(true).build()).also { created += it }
        val w = p.wrap(secret, ad)
        assertArrayEquals(secret, p.unwrap(w, ad))
        DeviceSupport.log("STRONGBOX|preferStrongBox key: ${p.describeKey(w)}")
        assertNotNull(p.describeKey(w))
    }

    @Test fun pairingAndMessagingRoundTrip() = s.pairingAndMessagingRoundTrip()
    @Test fun handlerFailureRollsBackReplayAndInbox() = s.handlerFailureRollsBackReplayAndInbox()
    @Test fun concurrentAcceptanceIsExactlyOnce() = s.concurrentAcceptanceIsExactlyOnce()
    @Test fun revocationBlocksPendingVerifiedMessage() = s.revocationBlocksPendingVerifiedMessage()
    @Test fun restartPersistence() = s.restartPersistence()
    @Test fun resetDisablesOldRelationshipsAndNotifies() = s.resetDisablesOldRelationshipsAndNotifies()
    @Test fun resetNotificationIsRedeliveredAfterListenerFailure() = s.resetNotificationIsRedeliveredAfterListenerFailure()
    @Test fun deletedWrappingKeyIsExplicitAndNotRegenerated() = s.deletedWrappingKeyIsExplicitAndNotRegenerated { DeviceSupport.deleteKeystoreEntry(it) }
    @Test fun tamperedStoredBlobIsDetected() = s.tamperedStoredBlobIsDetected()
}
