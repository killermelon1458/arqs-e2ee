package us.voidpoint.arqs.e2ee.android

/**
 * Typed Android Keystore wrapping failure. [AndroidKeystoreKeyProtector] throws the core
 * [us.voidpoint.arqs.e2ee.store.KeyUnavailableException] (as the `KeyProtector` SPI requires) with
 * an instance of this class as its `cause`; [AndroidE2ee.load] surfaces it to the application.
 *
 * Messages are fixed strings: never key material, plaintext or provider secrets.
 */
public class KeystoreKeyException @JvmOverloads constructor(
    public val reason: Reason,
    message: String,
    cause: Throwable? = null,
    /**
     * The Keystore returned no key for the stored alias. Reported as TRANSIENT
     * [Reason.KEYSTORE_UNAVAILABLE] until [AndroidE2ee.load] has confirmed it by repeated persisted
     * observations, then as [Reason.KEY_MISSING] (AR-05).
     */
    public val keyNotFound: Boolean = false,
    /** [Reason.USER_AUTHENTICATION_REQUIRED] observed while the device was unlocked (AR-06). */
    public val authRequiredWhileUnlocked: Boolean = false,
) : Exception("$reason: $message", cause) {

    public enum class Reason(
        /** True if the condition can never resolve for this identity (terminal IDENTITY_UNAVAILABLE). */
        public val permanent: Boolean,
    ) {
        /** `KeyPermanentlyInvalidatedException`: e.g. secure lock screen removed for an auth-bound key. */
        KEY_INVALIDATED(true),

        /**
         * The wrapping key named by the stored blob does not exist (deleted, app data cleared,
         * restored backup). CONFIRMED only: [AndroidE2ee.load] reports it after
         * [AndroidE2ee.KEY_MISSING_OBSERVATIONS] "not found" observations spanning at least
         * [AndroidE2ee.KEY_MISSING_MIN_SPAN_MILLIS], persisted across process starts (AR-05).
         * Earlier observations are [KEYSTORE_UNAVAILABLE] with [keyNotFound] set.
         */
        KEY_MISSING(true),

        /** GCM authentication failed: ciphertext, IV, alias or bound record/context were modified or swapped. */
        TAMPERED(true),

        /** The stored blob is not a well-formed version-1 wrapped key. */
        MALFORMED(true),

        /** Optional auth policy only: the user must authenticate (unlock) before the key can be used. */
        USER_AUTHENTICATION_REQUIRED(false),

        /**
         * Optional auth policy only (AR-06): "authentication required" kept failing while the device
         * was unlocked ([AndroidE2ee.AUTH_SUSPECT_OBSERVATIONS] persisted observations spanning
         * [AndroidE2ee.AUTH_SUSPECT_MIN_SPAN_MILLIS]). On API 26 an invalidated auth-bound key looks
         * exactly like this. Not proven permanent: stop silent background retries, ask the user to
         * authenticate, and if loading still fails right afterwards offer an explicit reset.
         */
        KEY_INVALIDATION_SUSPECTED(false),

        /** Keystore temporarily unavailable or failed without a definitive answer: retry with backoff. */
        KEYSTORE_UNAVAILABLE(false),
    }
}
