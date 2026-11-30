package us.voidpoint.arqs.e2ee.android

import us.voidpoint.arqs.e2ee.store.KeyProtector
import us.voidpoint.arqs.e2ee.store.KeyUnavailableException
import java.security.GeneralSecurityException
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * [KeyProtector] backed by a non-exportable Android Keystore AES-256-GCM wrapping key
 * (IMPLEMENTATION_PLAN.md "Android adapter").
 *
 * - **One fresh Keystore key per wrap.** The engine calls [wrap] exactly once per identity creation
 *   or explicit reset. Each call generates a new AES-256 key under a new random alias
 *   (`arqs-e2ee.<namespace>.<32 hex>`) so a reset never touches the previous identity's key.
 * - **Provider-managed IV.** Keys require randomized encryption; Keystore chooses the 96-bit GCM IV
 *   for every wrap (the caller cannot supply one). The IV is stored next to the ciphertext.
 * - **Binding.** GCM AAD = domain || version || alias || the engine's associated data (which binds
 *   the identity record: context and both public keys). Moving a blob to another record, editing
 *   the alias or swapping keys fails authentication ([KeystoreKeyException.Reason.TAMPERED]).
 * - **Atomic app-private persistence.** The blob is returned to the engine, which stores it inside
 *   the identity record in the same [us.voidpoint.arqs.e2ee.store.SecurityStore] transaction as the
 *   rest of the identity ([AndroidSqliteSecurityStore]: app-private `no_backup/` or the app's own DB).
 * - **No silent regeneration.** [unwrap] never creates a key. An invalidated key is a permanent,
 *   typed failure; recovery is an explicit [AndroidE2ee.reset] (new identity, re-pair). A key that
 *   the Keystore does not return is reported as TRANSIENT `KEYSTORE_UNAVAILABLE` with
 *   [KeystoreKeyException.keyNotFound] set: on some releases a busy or restarting Keystore daemon
 *   answers "not found" (AR-05). [AndroidE2ee.load] confirms `KEY_MISSING` only after repeated,
 *   persisted observations.
 * - **Key lifecycle.** Keys are deleted only through [AndroidE2ee] using the store-owned key
 *   registry (AR-03/AR-04): never "every alias of the namespace except mine".
 *
 * Blob format v1: `0x01 | aliasLen u8 | alias ASCII | ivLen u8 (=12) | iv | ciphertext||tag(16)`.
 *
 * The X25519/Ed25519 private keys themselves are NOT hardware-backed or non-exportable: they are
 * decrypted into process memory when the identity loads. Only the wrapping key is in Keystore.
 *
 * Thread-safe. Calls block (Keystore IPC); do not call on the main thread.
 */
public class AndroidKeystoreKeyProtector internal constructor(
    /** Alias namespace; one per independent identity/store in the app. */
    public val namespace: String,
    public val policy: KeystorePolicy,
    private val source: WrappingKeySource,
) : KeyProtector {
    private val random = SecureRandom()
    private val lastFailure = ThreadLocal<KeystoreKeyException?>()
    private val aliasPrefix = "$ALIAS_ROOT.$namespace."

    init {
        require(NAMESPACE.matches(namespace)) { "namespace must match ${NAMESPACE.pattern}" }
    }

    override fun wrap(plaintext: ByteArray, associatedData: ByteArray): ByteArray = wrapReserving(plaintext, associatedData, null)

    /**
     * [wrap] that first hands the new alias to [reserve] (which records it durably as PENDING in
     * the store's key registry) BEFORE the key is generated. If [reserve] throws, no key is created.
     */
    internal fun wrapReserving(plaintext: ByteArray, associatedData: ByteArray, reserve: ((String) -> Unit)?): ByteArray {
        lastFailure.remove()
        val alias = newAlias()
        if (reserve != null) {
            try { reserve(alias) } catch (e: Exception) {
                throw fail(KeystoreKeyException.Reason.KEYSTORE_UNAVAILABLE, "cannot register wrapping key", e)
            }
        }
        val key = try {
            source.create(alias, policy)
        } catch (e: Exception) {
            throw fail(source.classify(e, WrappingKeySource.Phase.GENERATE), "cannot generate wrapping key", e)
        }
        try {
            val c = Cipher.getInstance(TRANSFORMATION)
            try {
                c.init(Cipher.ENCRYPT_MODE, key)
            } catch (e: GeneralSecurityException) {
                throw fail(source.classify(e, WrappingKeySource.Phase.INIT), "wrapping key unusable", e)
            }
            val iv = c.iv ?: throw fail(KeystoreKeyException.Reason.KEYSTORE_UNAVAILABLE, "provider returned no IV", null)
            if (iv.size != IV_BYTES) throw fail(KeystoreKeyException.Reason.KEYSTORE_UNAVAILABLE, "unexpected IV length", null)
            val aliasBytes = alias.toByteArray(Charsets.US_ASCII)
            c.updateAAD(aad(aliasBytes, associatedData))
            val ct = try {
                c.doFinal(plaintext)
            } catch (e: GeneralSecurityException) {
                throw fail(source.classify(e, WrappingKeySource.Phase.CRYPT), "wrap failed", e)
            }
            val out = ByteArray(1 + 1 + aliasBytes.size + 1 + iv.size + ct.size)
            var o = 0
            out[o++] = VERSION
            out[o++] = aliasBytes.size.toByte()
            System.arraycopy(aliasBytes, 0, out, o, aliasBytes.size); o += aliasBytes.size
            out[o++] = iv.size.toByte()
            System.arraycopy(iv, 0, out, o, iv.size); o += iv.size
            System.arraycopy(ct, 0, out, o, ct.size)
            return out
        } catch (e: KeyUnavailableException) {
            deleteQuietly(alias) // never leave a key that protects nothing
            throw e
        } catch (e: RuntimeException) {
            deleteQuietly(alias)
            throw fail(KeystoreKeyException.Reason.KEYSTORE_UNAVAILABLE, "wrap failed", e)
        }
    }

    override fun unwrap(wrapped: ByteArray, associatedData: ByteArray): ByteArray {
        lastFailure.remove()
        val blob = Blob.parse(wrapped) ?: throw fail(KeystoreKeyException.Reason.MALFORMED, "malformed wrapped key", null)
        if (!blob.alias.startsWith(aliasPrefix)) {
            // A blob from another namespace/protector: treat as a mismatched (tampered) record.
            throw fail(KeystoreKeyException.Reason.TAMPERED, "wrapped key belongs to another namespace", null)
        }
        val key = try {
            source.get(blob.alias)
        } catch (e: Exception) {
            throw fail(source.classify(e, WrappingKeySource.Phase.LOOKUP), "keystore lookup failed", e)
        } ?: throw fail(KeystoreKeyException.Reason.KEYSTORE_UNAVAILABLE, "wrapping key not found (unconfirmed)", null, keyNotFound = true)
        return try {
            val c = Cipher.getInstance(TRANSFORMATION)
            try {
                c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, blob.iv))
            } catch (e: GeneralSecurityException) {
                throw fail(source.classify(e, WrappingKeySource.Phase.INIT), "wrapping key unusable", e)
            }
            c.updateAAD(aad(blob.aliasBytes, associatedData))
            try {
                c.doFinal(blob.ciphertext)
            } catch (e: AEADBadTagException) {
                throw fail(KeystoreKeyException.Reason.TAMPERED, "wrapped key failed authentication", null)
            } catch (e: GeneralSecurityException) {
                throw fail(source.classify(e, WrappingKeySource.Phase.CRYPT), "unwrap failed", e)
            }
        } catch (e: KeyUnavailableException) {
            throw e
        } catch (e: RuntimeException) {
            throw fail(source.classify(e, WrappingKeySource.Phase.CRYPT), "unwrap failed", e)
        }
    }

    /**
     * The typed failure of the most recent [wrap]/[unwrap] on the CALLING thread, then cleared.
     * [AndroidE2ee.load] uses this because the core engine reports only a category.
     */
    public fun takeLastFailure(): KeystoreKeyException? = lastFailure.get().also { lastFailure.remove() }

    /** The Keystore alias named by a wrapped blob, or null if the blob is malformed. */
    public fun aliasOf(wrapped: ByteArray): String? = Blob.parse(wrapped)?.alias

    /** Aliases of this namespace currently present in Keystore. */
    @Throws(KeystoreKeyException::class)
    public fun aliases(): List<String> = try {
        source.aliases().filter { it.startsWith(aliasPrefix) }.sorted()
    } catch (e: Exception) {
        throw KeystoreKeyException(KeystoreKeyException.Reason.KEYSTORE_UNAVAILABLE, "cannot list keys", e)
    }

    /** True if [alias] belongs to this protector's namespace. */
    public fun ownsAlias(alias: String): Boolean = alias.startsWith(aliasPrefix)

    /**
     * Deletes ONE wrapping key of this namespace. Internal: only [AndroidE2ee]'s registry-based
     * pruning (and tests) call it; deleting a key a committed identity uses loses that identity.
     */
    @Throws(KeystoreKeyException::class)
    internal fun deleteAlias(alias: String) {
        require(ownsAlias(alias)) { "alias outside this protector's namespace" }
        try { source.delete(alias) } catch (e: Exception) {
            throw KeystoreKeyException(KeystoreKeyException.Reason.KEYSTORE_UNAVAILABLE, "cannot delete key", e)
        }
    }

    /** Diagnostic properties of the key protecting [wrapped] (null if absent). */
    @Throws(KeystoreKeyException::class)
    public fun describeKey(wrapped: ByteArray): WrappingKeyInfo? {
        val alias = aliasOf(wrapped) ?: throw KeystoreKeyException(KeystoreKeyException.Reason.MALFORMED, "malformed wrapped key")
        return try { source.describe(alias) } catch (e: Exception) {
            throw KeystoreKeyException(KeystoreKeyException.Reason.KEYSTORE_UNAVAILABLE, "cannot describe key", e)
        }
    }

    override fun toString(): String = "AndroidKeystoreKeyProtector($namespace, <redacted>)"

    private fun newAlias(): String {
        val r = ByteArray(16).also { random.nextBytes(it) }
        return aliasPrefix + r.joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    private fun deleteQuietly(alias: String) {
        try { source.delete(alias) } catch (_: Exception) { /* best effort */ }
    }

    private fun fail(reason: KeystoreKeyException.Reason, message: String, cause: Throwable?, keyNotFound: Boolean = false): KeyUnavailableException {
        // AR-06: note whether an "authentication required" failure happened while the device was
        // unlocked (on API 26 an invalidated auth-bound key can look exactly like this).
        val unlocked = reason == KeystoreKeyException.Reason.USER_AUTHENTICATION_REQUIRED &&
            (try { source.deviceUnlocked() } catch (_: Exception) { null }) == true
        val typed = KeystoreKeyException(reason, message, cause, keyNotFound, unlocked)
        lastFailure.set(typed)
        return KeyUnavailableException(reason.permanent, typed.message ?: message, typed)
    }

    internal class Blob(val aliasBytes: ByteArray, val iv: ByteArray, val ciphertext: ByteArray) {
        val alias: String get() = String(aliasBytes, Charsets.US_ASCII)

        companion object {
            fun parse(b: ByteArray): Blob? {
                if (b.size < 2 || b[0] != VERSION) return null
                val aLen = b[1].toInt() and 0xff
                if (aLen == 0 || aLen > MAX_ALIAS) return null
                var o = 2
                if (b.size < o + aLen + 1) return null
                val alias = b.copyOfRange(o, o + aLen); o += aLen
                if (alias.any { it < 0x21 || it > 0x7e }) return null
                val ivLen = b[o++].toInt() and 0xff
                if (ivLen != IV_BYTES || b.size < o + ivLen + TAG_BITS / 8) return null
                val iv = b.copyOfRange(o, o + ivLen); o += ivLen
                return Blob(alias, iv, b.copyOfRange(o, b.size))
            }
        }
    }

    public companion object {
        internal const val VERSION: Byte = 1
        internal const val TRANSFORMATION = "AES/GCM/NoPadding"
        internal const val TAG_BITS = 128
        internal const val IV_BYTES = 12
        internal const val MAX_ALIAS = 96
        internal const val ALIAS_ROOT = "arqs-e2ee"
        private val DOMAIN = "arqs-e2ee.android-keystore-wrap".toByteArray(Charsets.US_ASCII)
        private val NAMESPACE = Regex("[A-Za-z0-9_-]{1,32}")

        internal fun aliasPrefix(namespace: String): String = "$ALIAS_ROOT.$namespace."

        /** AR-07: `unlockedDeviceRequired` cannot be enforced below API 28; refuse instead of ignoring it. */
        internal fun checkPolicySupported(policy: KeystorePolicy, sdkInt: Int) {
            require(!policy.unlockedDeviceRequired || sdkInt >= 28) {
                "KeystorePolicy.unlockedDeviceRequired needs API 28+ (device is API $sdkInt); it would be silently ignored"
            }
        }

        /** Default namespace for the single identity of an application. */
        public const val DEFAULT_NAMESPACE: String = "identity"

        /**
         * Protector using the platform `AndroidKeyStore` provider. [namespace] must be unique per
         * identity/store in the application (letters, digits, `_`, `-`; 1–32 chars).
         */
        @JvmStatic
        @JvmOverloads
        public fun create(namespace: String = DEFAULT_NAMESPACE, policy: KeystorePolicy = KeystorePolicy.defaults()): AndroidKeystoreKeyProtector {
            checkPolicySupported(policy, android.os.Build.VERSION.SDK_INT)
            return AndroidKeystoreKeyProtector(namespace, policy, AndroidKeystoreSource())
        }

        /**
         * Same, with a [context] used to classify auth-bound key failures: if the optional
         * user-authentication policy is used and the secure lock screen has been removed, failures
         * are reported as KEY_INVALIDATED (permanent) instead of USER_AUTHENTICATION_REQUIRED, and
         * "authentication required" failures while the device is unlocked are counted so that
         * [AndroidE2ee.load] can escalate them (AR-06). Recommended whenever [policy] requires user
         * authentication.
         *
         * Throws IllegalArgumentException if [policy] requests `unlockedDeviceRequired` below API 28 (AR-07).
         */
        @JvmStatic
        @JvmOverloads
        public fun create(context: android.content.Context, namespace: String = DEFAULT_NAMESPACE, policy: KeystorePolicy = KeystorePolicy.defaults()): AndroidKeystoreKeyProtector {
            checkPolicySupported(policy, android.os.Build.VERSION.SDK_INT)
            val km = context.applicationContext.getSystemService(android.content.Context.KEYGUARD_SERVICE) as android.app.KeyguardManager
            return AndroidKeystoreKeyProtector(namespace, policy, AndroidKeystoreSource({ km.isDeviceSecure }, { !km.isDeviceLocked }))
        }

        /** GCM AAD: length-prefixed, so alias/associated-data boundaries are unambiguous. */
        internal fun aad(alias: ByteArray, associatedData: ByteArray): ByteArray {
            val out = ByteArray(DOMAIN.size + 1 + 1 + 1 + alias.size + 4 + associatedData.size)
            var o = 0
            System.arraycopy(DOMAIN, 0, out, o, DOMAIN.size); o += DOMAIN.size
            out[o++] = 0
            out[o++] = VERSION
            out[o++] = alias.size.toByte()
            System.arraycopy(alias, 0, out, o, alias.size); o += alias.size
            val n = associatedData.size
            out[o++] = (n ushr 24).toByte(); out[o++] = (n ushr 16).toByte(); out[o++] = (n ushr 8).toByte(); out[o++] = n.toByte()
            System.arraycopy(associatedData, 0, out, o, n)
            return out
        }
    }
}

/** Non-secret diagnostics of a wrapping key. [securityLevel] is null below API 31. */
public class WrappingKeyInfo(
    public val alias: String,
    public val insideSecureHardware: Boolean,
    /** `KeyProperties.SECURITY_LEVEL_*` name (API 31+), e.g. TRUSTED_ENVIRONMENT, STRONGBOX, SOFTWARE. */
    public val securityLevel: String?,
    public val userAuthenticationRequired: Boolean,
    public val keySizeBits: Int,
) {
    override fun toString(): String =
        "WrappingKeyInfo(insideSecureHardware=$insideSecureHardware, securityLevel=$securityLevel, auth=$userAuthenticationRequired, bits=$keySizeBits)"
}

/** Key source SPI (Android Keystore in production; a software map in JVM unit tests). */
internal interface WrappingKeySource {
    enum class Phase { GENERATE, LOOKUP, INIT, CRYPT }

    fun create(alias: String, policy: KeystorePolicy): SecretKey
    fun get(alias: String): SecretKey?
    fun delete(alias: String)
    fun aliases(): List<String>
    fun describe(alias: String): WrappingKeyInfo?

    /** Maps a provider exception to a typed reason (platform-specific exception classes). */
    fun classify(e: Throwable, phase: Phase): KeystoreKeyException.Reason

    /** True if the device is currently unlocked, false if locked, null if unknown. */
    fun deviceUnlocked(): Boolean? = null
}
