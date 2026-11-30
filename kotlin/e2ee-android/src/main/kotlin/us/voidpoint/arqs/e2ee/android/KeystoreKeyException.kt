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
) : Exception("$reason: $message", cause) {

    public enum class Reason(
        /** True if the condition can never resolve for this identity (terminal IDENTITY_UNAVAILABLE). */
        public val permanent: Boolean,
    ) {
        /** `KeyPermanentlyInvalidatedException`: e.g. secure lock screen removed for an auth-bound key. */
        KEY_INVALIDATED(true),

        /** The wrapping key named by the stored blob does not exist (deleted, app data cleared, restored backup). */
        KEY_MISSING(true),

        /** GCM authentication failed: ciphertext, IV, alias or bound record/context were modified or swapped. */
        TAMPERED(true),

        /** The stored blob is not a well-formed version-1 wrapped key. */
        MALFORMED(true),

        /** Optional auth policy only: the user must authenticate (unlock) before the key can be used. */
        USER_AUTHENTICATION_REQUIRED(false),

        /** Keystore temporarily unavailable or failed without a definitive answer: retry with backoff. */
        KEYSTORE_UNAVAILABLE(false),
    }
}
