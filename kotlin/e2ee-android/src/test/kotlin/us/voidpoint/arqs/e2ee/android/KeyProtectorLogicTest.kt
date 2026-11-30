package us.voidpoint.arqs.e2ee.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import us.voidpoint.arqs.e2ee.android.testkit.SoftwareKeySource
import us.voidpoint.arqs.e2ee.store.KeyUnavailableException

/** JVM tests of the wrapping format/AAD/error logic with a software key source (no Keystore). */
class KeyProtectorLogicTest {
    private val src = SoftwareKeySource()
    private val p = AndroidKeystoreKeyProtector("unit", KeystorePolicy.defaults(), src)
    private val secret = ByteArray(65) { it.toByte() }
    private val ad = "identity-record-binding".toByteArray()

    private fun expect(reason: KeystoreKeyException.Reason, block: () -> Unit) {
        try { block(); fail("expected $reason") } catch (e: KeyUnavailableException) {
            val typed = e.cause as KeystoreKeyException
            assertEquals(reason, typed.reason)
            assertEquals(reason.permanent, e.permanent)
            assertEquals(reason, p.takeLastFailure()?.reason)
        }
    }

    @Test fun roundTripFreshKeyAndIvPerWrap() {
        val a = p.wrap(secret, ad); val b = p.wrap(secret, ad)
        assertArrayEquals(secret, p.unwrap(a, ad))
        assertArrayEquals(secret, p.unwrap(b, ad))
        assertFalse(a.contentEquals(b))
        val ba = AndroidKeystoreKeyProtector.Blob.parse(a)!!; val bb = AndroidKeystoreKeyProtector.Blob.parse(b)!!
        assertFalse(ba.iv.contentEquals(bb.iv))
        assertTrue(ba.alias != bb.alias)
        assertTrue(ba.alias.startsWith("arqs-e2ee.unit."))
        assertEquals(2, p.aliases().size)
        assertEquals(1 + 1 + ba.aliasBytes.size + 1 + 12 + secret.size + 16, a.size)
    }

    @Test fun associatedDataBindsRecord() {
        val w = p.wrap(secret, ad)
        expect(KeystoreKeyException.Reason.TAMPERED) { p.unwrap(w, ad + 0) }
        expect(KeystoreKeyException.Reason.TAMPERED) { p.unwrap(w, ByteArray(0)) }
    }

    @Test fun everyByteOfIvAndCiphertextIsAuthenticated() {
        val w = p.wrap(secret, ad)
        val blob = AndroidKeystoreKeyProtector.Blob.parse(w)!!
        val start = 2 + blob.aliasBytes.size + 1
        for (i in start until w.size) {
            val t = w.copyOf(); t[i] = (t[i].toInt() xor 0x01).toByte()
            expect(KeystoreKeyException.Reason.TAMPERED) { p.unwrap(t, ad) }
        }
        expect(KeystoreKeyException.Reason.TAMPERED) { p.unwrap(w.copyOf(w.size - 1), ad) }
    }

    @Test fun aliasSwapToAnotherExistingKeyIsTamper() {
        val w1 = p.wrap(secret, ad); val w2 = p.wrap(secret, ad)
        val b1 = AndroidKeystoreKeyProtector.Blob.parse(w1)!!; val b2 = AndroidKeystoreKeyProtector.Blob.parse(w2)!!
        val swapped = w1.copyOf()
        System.arraycopy(b2.aliasBytes, 0, swapped, 2, b2.aliasBytes.size)
        assertEquals(b1.aliasBytes.size, b2.aliasBytes.size)
        expect(KeystoreKeyException.Reason.TAMPERED) { p.unwrap(swapped, ad) }
    }

    /** AR-05: a null lookup is an UNCONFIRMED (transient) not-found; AndroidE2ee.load confirms KEY_MISSING. */
    @Test fun missingKeyIsUnconfirmedTransientAndNeverRegenerated() {
        val w = p.wrap(secret, ad)
        val alias = p.aliasOf(w)!!
        src.delete(alias)
        expect(KeystoreKeyException.Reason.KEYSTORE_UNAVAILABLE) { p.unwrap(w, ad) }
        try { p.unwrap(w, ad); fail() } catch (e: KeyUnavailableException) { assertTrue((e.cause as KeystoreKeyException).keyNotFound) }
        assertTrue(p.aliases().isEmpty())
        expect(KeystoreKeyException.Reason.KEYSTORE_UNAVAILABLE) { p.unwrap(w, ad) }
        assertTrue("unwrap must not create keys", p.aliases().isEmpty())
    }

    @Test fun malformedBlobs() {
        for (b in listOf(ByteArray(0), byteArrayOf(2, 1, 0x41), byteArrayOf(1, 0), byteArrayOf(1, 5, 0x41))) {
            expect(KeystoreKeyException.Reason.MALFORMED) { p.unwrap(b, ad) }
        }
        val w = p.wrap(secret, ad)
        val bad = w.copyOf(); bad[2 + AndroidKeystoreKeyProtector.Blob.parse(w)!!.aliasBytes.size] = 16 // IV length
        expect(KeystoreKeyException.Reason.MALFORMED) { p.unwrap(bad, ad) }
    }

    @Test fun otherNamespaceIsRejected() {
        val other = AndroidKeystoreKeyProtector("other", KeystorePolicy.defaults(), src)
        val w = other.wrap(secret, ad)
        expect(KeystoreKeyException.Reason.TAMPERED) { p.unwrap(w, ad) }
        assertArrayEquals(secret, other.unwrap(w, ad))
    }

    @Test fun unavailableKeystoreIsTransient() {
        val w = p.wrap(secret, ad)
        src.unavailable = true
        expect(KeystoreKeyException.Reason.KEYSTORE_UNAVAILABLE) { p.unwrap(w, ad) }
        expect(KeystoreKeyException.Reason.KEYSTORE_UNAVAILABLE) { p.wrap(secret, ad) }
        src.unavailable = false
        assertArrayEquals(secret, p.unwrap(w, ad))
    }

    /** AR-03: single-alias deletion only, and only inside the protector's own namespace. */
    @Test fun deleteAliasIsSingleKeyAndNamespaceBound() {
        val w1 = p.wrap(secret, ad); val w2 = p.wrap(secret, ad)
        val other = AndroidKeystoreKeyProtector("unit2", KeystorePolicy.defaults(), src)
        val w3 = other.wrap(secret, ad)
        try { p.deleteAlias(other.aliasOf(w3)!!); fail() } catch (_: IllegalArgumentException) {}
        p.deleteAlias(p.aliasOf(w1)!!)
        expect(KeystoreKeyException.Reason.KEYSTORE_UNAVAILABLE) { p.unwrap(w1, ad) }
        assertArrayEquals(secret, p.unwrap(w2, ad))
        assertArrayEquals(secret, other.unwrap(w3, ad))
        assertNotNull(p.describeKey(w2))
        assertTrue(p.ownsAlias(p.aliasOf(w2)!!)); assertFalse(p.ownsAlias(other.aliasOf(w3)!!))
    }

    /** AR-07: unlockedDeviceRequired is refused below API 28 instead of being silently ignored. */
    @Test fun unlockedDeviceRequiredRefusedBelowApi28() {
        val pol = KeystorePolicy.builder().unlockedDeviceRequired(true).build()
        try { AndroidKeystoreKeyProtector.checkPolicySupported(pol, 27); fail() } catch (_: IllegalArgumentException) {}
        AndroidKeystoreKeyProtector.checkPolicySupported(pol, 28)
        AndroidKeystoreKeyProtector.checkPolicySupported(KeystorePolicy.defaults(), 26)
    }

    @Test fun aadEncodingIsLengthPrefixed() {
        val a = AndroidKeystoreKeyProtector.aad("ab".toByteArray(), "c".toByteArray())
        val b = AndroidKeystoreKeyProtector.aad("a".toByteArray(), "bc".toByteArray())
        assertFalse(a.contentEquals(b))
        assertEquals("redacted", if (p.toString().contains("redacted")) "redacted" else p.toString())
    }

    @Test fun namespaceValidated() {
        try { AndroidKeystoreKeyProtector("bad name!", KeystorePolicy.defaults(), src); fail() } catch (_: IllegalArgumentException) {}
        try { AndroidKeystoreKeyProtector("", KeystorePolicy.defaults(), src); fail() } catch (_: IllegalArgumentException) {}
    }
}
