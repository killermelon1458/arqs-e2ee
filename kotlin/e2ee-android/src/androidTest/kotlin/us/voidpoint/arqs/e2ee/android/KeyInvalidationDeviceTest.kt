package us.voidpoint.arqs.e2ee.android

import android.app.KeyguardManager
import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import us.voidpoint.arqs.e2ee.ErrorCategory
import us.voidpoint.arqs.e2ee.android.testkit.FakeClock
import us.voidpoint.arqs.e2ee.ApplicationContext
import java.io.File
import java.security.KeyStore

/**
 * KeyPermanentlyInvalidatedException path: an identity protected by an auth-bound wrapping key
 * (optional policy) becomes permanently unavailable when the secure lock screen is removed. The
 * test sets a PIN with `locksettings`, unlocks through the keyguard, creates the identity, removes
 * the PIN and expects an explicit KEY_INVALIDATED failure with no key regeneration.
 * MODIFIES THE DEVICE LOCK SCREEN (emulator only); always restores "no PIN".
 */
@RunWith(AndroidJUnit4::class)
class KeyInvalidationDeviceTest {
    private val ctx = DeviceSupport.context
    private val km = ctx.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
    private val pin = "1357"
    private var store: AndroidSqliteSecurityStore? = null
    private val name = "inval" + System.nanoTime()

    @After fun restore() {
        DeviceSupport.shell("locksettings clear --old $pin")
        store?.close()
        File(AndroidSqliteSecurityStore.standaloneDirectory(ctx), "$name.db").delete()
    }

    private fun waitFor(what: String, cond: () -> Boolean) {
        val end = System.currentTimeMillis() + 30_000
        while (System.currentTimeMillis() < end) { if (cond()) return; Thread.sleep(250) }
        throw AssertionError("timeout waiting for $what")
    }

    private fun unlock() {
        // Lock first so that the PIN entry is a real user authentication (issues a Keystore auth token).
        DeviceSupport.shell("input keyevent KEYCODE_SLEEP")
        waitFor("keyguard locked") { km.isKeyguardLocked }
        DeviceSupport.shell("input keyevent KEYCODE_WAKEUP")
        DeviceSupport.shell("wm dismiss-keyguard")
        Thread.sleep(1500)
        DeviceSupport.shell("input text $pin")
        DeviceSupport.shell("input keyevent KEYCODE_ENTER")
        waitFor("keyguard unlocked") { !km.isKeyguardLocked }
    }

    @Test fun removingSecureLockScreenInvalidatesAuthBoundIdentityExplicitly() {
        val out = DeviceSupport.shell("locksettings set-pin $pin")
        DeviceSupport.log("INVALIDATION|set-pin: ${out.trim().take(120)}")
        assumeTrue("locksettings unavailable on this image: $out", km.isDeviceSecure)
        val policy = KeystorePolicy.builder().userAuthenticationValiditySeconds(300).build()
        val ns = DeviceSupport.namespace("inv")
        val protector = AndroidKeystoreKeyProtector.create(ctx, ns, policy)
        val clock = FakeClock()
        val appCtx = ApplicationContext.of("us.voidpoint.arqs.e2ee.android.test")
        val s = AndroidSqliteSecurityStore.openStandalone(ctx, name).also { store = it }

        // Before any user authentication the auth-bound key cannot be used: TRANSIENT, typed.
        val before = runCatching { AndroidE2ee.initialize(s, protector, appCtx, clock = clock) }
        DeviceSupport.log("INVALIDATION|initialize before unlock: " + (before.exceptionOrNull()?.let { (it.cause?.cause as? KeystoreKeyException)?.reason ?: it } ?: "succeeded"))
        if (before.isFailure) {
            val k = before.exceptionOrNull()!!.cause?.cause as KeystoreKeyException
            assertEquals(KeystoreKeyException.Reason.USER_AUTHENTICATION_REQUIRED, k.reason)
            assertFalse(k.reason.permanent)
            unlock()
            AndroidE2ee.initialize(s, protector, appCtx, clock = clock)
        }
        val e1 = AndroidE2ee.load(s, protector, clock = clock)
        val blob = s.inTransaction { it.readIdentity()!!.protectedPrivateKeys }
        val aliases = protector.aliases()
        assertTrue(protector.describeKey(blob)!!.userAuthenticationRequired)

        // Remove the secure lock screen -> Keystore permanently invalidates the auth-bound key.
        DeviceSupport.shell("locksettings clear --old $pin")
        waitFor("lock screen removed") { !km.isDeviceSecure }
        // AR-05: a key the platform deleted (API 36) is first an unconfirmed transient not-found;
        // repeated persisted observations confirm KEY_MISSING.
        var failure: IdentityLoadException? = null
        for (i in 1..AndroidE2ee.KEY_MISSING_OBSERVATIONS) {
            failure = try { AndroidE2ee.load(s, protector, clock = clock); null } catch (e: IdentityLoadException) { e }
            if (failure?.keyFailure?.keyNotFound != true || failure.keyFailure?.reason == KeystoreKeyException.Reason.KEY_MISSING) break
            DeviceSupport.log("INVALIDATION|unconfirmed not-found observation $i: ${failure.keyFailure?.reason}")
            clock.advance(AndroidE2ee.KEY_MISSING_MIN_SPAN_MILLIS)
        }
        DeviceSupport.log("INVALIDATION|load after removing lock screen: ${failure?.keyFailure?.reason} / ${failure?.category}")
        requireNotNull(failure) { "load unexpectedly succeeded after invalidation" }
        var t: Throwable? = failure.keyFailure
        while (t != null) { DeviceSupport.log("INVALIDATION|cause ${t.javaClass.name}: ${t.message}"); t = t.cause }
        // Platform-dependent (observed): API 26 keeps the entry and fails at lookup ("User
        // authentication required" with no lock screen -> KEY_INVALIDATED); API 36 deletes the
        // auth-bound entry when the lock screen is removed (-> KEY_MISSING). Both are permanent.
        val reason = failure.keyFailure?.reason
        assertTrue("reason $reason", reason == KeystoreKeyException.Reason.KEY_INVALIDATED || reason == KeystoreKeyException.Reason.KEY_MISSING)
        assertTrue(reason!!.permanent)
        assertEquals(ErrorCategory.IDENTITY_UNAVAILABLE, failure.category)
        assertFalse(failure.isTransient)
        assertTrue("no key may be generated by a failed load", aliases.toSet().containsAll(protector.aliases()))
        assertArrayEquals("identity record untouched", blob, s.inTransaction { it.readIdentity()!!.protectedPrivateKeys })

        // Explicit recovery: reset with a policy usable without a lock screen (new identity, re-pair).
        val recovery = AndroidKeystoreKeyProtector.create(ctx, ns, KeystorePolicy.defaults())
        var notified = 0
        val fresh = AndroidE2ee.reset(s, recovery, appCtx, { notified++ }, clock = clock)
        assertEquals(1, notified)
        assertTrue(fresh.identityId != e1.identityId)
        AndroidE2ee.load(s, recovery, clock = clock)
        val ks = KeyStore.getInstance("AndroidKeyStore"); ks.load(null)
        for (a in recovery.aliases()) {
            // API 26 (observed): deleting the invalidated auth-bound key fails; record, do not fail.
            val r = runCatching { ks.deleteEntry(a) }
            if (r.isFailure) DeviceSupport.log("INVALIDATION|cleanup deleteEntry failed: ${r.exceptionOrNull()?.message}")
        }
    }
}
