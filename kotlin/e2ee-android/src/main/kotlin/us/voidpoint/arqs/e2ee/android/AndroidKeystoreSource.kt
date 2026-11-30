package us.voidpoint.arqs.e2ee.android

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/** Android Keystore (`AndroidKeyStore` provider) implementation of [WrappingKeySource]. */
internal class AndroidKeystoreSource(
    /** Whether a secure lock screen exists (KeyguardManager.isDeviceSecure), or null if unknown. */
    private val deviceSecure: (() -> Boolean)? = null,
    /** Whether the device is currently unlocked (!KeyguardManager.isDeviceLocked), or null if unknown. */
    private val unlocked: (() -> Boolean)? = null,
) : WrappingKeySource {
    override fun deviceUnlocked(): Boolean? = unlocked?.invoke()

    private val lock = Any()
    @Volatile private var ks: KeyStore? = null

    private fun keyStore(): KeyStore = ks ?: synchronized(lock) {
        ks ?: KeyStore.getInstance(PROVIDER).also { it.load(null); ks = it }
    }

    override fun create(alias: String, policy: KeystorePolicy): SecretKey {
        if (policy.preferStrongBox && Build.VERSION.SDK_INT >= 28) {
            try {
                return generate(alias, policy, strongBox = true)
            } catch (e: Exception) {
                if (!isStrongBoxUnavailable(e)) throw e
                // fall through: StrongBox is a preference, not a requirement
            }
        }
        return generate(alias, policy, strongBox = false)
    }

    private fun isStrongBoxUnavailable(e: Throwable): Boolean {
        var t: Throwable? = e
        while (t != null) {
            if (Build.VERSION.SDK_INT >= 28 && t is StrongBoxUnavailableException) return true
            t = t.cause
        }
        return false
    }

    private fun generate(alias: String, policy: KeystorePolicy, strongBox: Boolean): SecretKey {
        val b = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
        if (policy.requiresUserAuthentication) {
            b.setUserAuthenticationRequired(true)
            if (Build.VERSION.SDK_INT >= 30) {
                b.setUserAuthenticationParameters(
                    policy.userAuthenticationValiditySeconds,
                    KeyProperties.AUTH_DEVICE_CREDENTIAL or KeyProperties.AUTH_BIOMETRIC_STRONG,
                )
            } else {
                @Suppress("DEPRECATION")
                b.setUserAuthenticationValidityDurationSeconds(policy.userAuthenticationValiditySeconds)
            }
        }
        // AR-07: never silently drop the restriction (the factories already refuse this policy).
        if (policy.unlockedDeviceRequired && Build.VERSION.SDK_INT < 28) {
            throw UnsupportedOperationException("unlockedDeviceRequired needs API 28+")
        }
        if (Build.VERSION.SDK_INT >= 28) {
            if (policy.unlockedDeviceRequired) b.setUnlockedDeviceRequired(true)
            if (strongBox) b.setIsStrongBoxBacked(true)
        }
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        g.init(b.build())
        return g.generateKey()
    }

    /**
     * Null means "the Keystore returned nothing", which is NOT proof of absence: API 26 keystore and
     * keystore2 may report a daemon failure as not-found (AR-05). The protector reports it as transient.
     */
    override fun get(alias: String): SecretKey? {
        val s = keyStore()
        if (!s.containsAlias(alias)) return null
        return s.getKey(alias, null) as? SecretKey
    }

    override fun delete(alias: String) {
        val s = keyStore()
        if (s.containsAlias(alias)) s.deleteEntry(alias)
    }

    override fun aliases(): List<String> = keyStore().aliases().toList()

    override fun describe(alias: String): WrappingKeyInfo? {
        val key = get(alias) ?: return null
        val f = SecretKeyFactory.getInstance(key.algorithm, PROVIDER)
        val info = f.getKeySpec(key, KeyInfo::class.java) as KeyInfo
        val level = if (Build.VERSION.SDK_INT >= 31) securityLevelName(info.securityLevel) else null
        @Suppress("DEPRECATION")
        val inside = info.isInsideSecureHardware
        return WrappingKeyInfo(alias, inside, level, info.isUserAuthenticationRequired, info.keySize)
    }

    private fun securityLevelName(l: Int): String = when (l) {
        KeyProperties.SECURITY_LEVEL_SOFTWARE -> "SOFTWARE"
        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TRUSTED_ENVIRONMENT"
        KeyProperties.SECURITY_LEVEL_STRONGBOX -> "STRONGBOX"
        KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "UNKNOWN_SECURE"
        else -> "UNKNOWN"
    }

    override fun classify(e: Throwable, phase: WrappingKeySource.Phase): KeystoreKeyException.Reason {
        var t: Throwable? = e
        var authRequired = false
        while (t != null) {
            when (t) {
                is KeyPermanentlyInvalidatedException -> return KeystoreKeyException.Reason.KEY_INVALIDATED
                is UserNotAuthenticatedException -> authRequired = true
                is javax.crypto.AEADBadTagException -> return KeystoreKeyException.Reason.TAMPERED
                // API 26 (observed): getKey() of an auth-bound key fails with UnrecoverableKeyException
                // caused by android.security.KeyStoreException "User authentication required".
                is java.security.UnrecoverableKeyException ->
                    if (t.cause?.message?.contains("authentication", ignoreCase = true) == true) authRequired = true
            }
            t = t.cause
        }
        if (authRequired) {
            // An auth-bound key without a secure lock screen can never be used again: the platform
            // invalidates such keys when the lock screen is removed (reported as "authentication
            // required" on some releases instead of KeyPermanentlyInvalidatedException).
            val secure = try { deviceSecure?.invoke() } catch (_: Exception) { null }
            return if (secure == false) KeystoreKeyException.Reason.KEY_INVALIDATED
            else KeystoreKeyException.Reason.USER_AUTHENTICATION_REQUIRED
        }
        // Anything else (including UnrecoverableKeyException / KeyStoreException without a definitive
        // cause, e.g. a locked or restarting keystore daemon) is treated as TRANSIENT: declaring the
        // identity permanently lost on an ambiguous error would force needless re-pairing.
        return KeystoreKeyException.Reason.KEYSTORE_UNAVAILABLE
    }

    companion object {
        const val PROVIDER = "AndroidKeyStore"
    }
}
