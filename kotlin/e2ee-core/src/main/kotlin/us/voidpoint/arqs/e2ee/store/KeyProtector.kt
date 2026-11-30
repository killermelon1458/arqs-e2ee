package us.voidpoint.arqs.e2ee.store

/**
 * At-rest protection for local private keys (§11.2, IMPLEMENTATION_PLAN.md "JVM storage contract").
 *
 * The engine calls [wrap] exactly once per identity creation with the raw private key material and
 * an associated-data value that binds the blob to its identity record; it stores only the result.
 * [unwrap] is called on load. This is the only interface through which private bytes leave the core,
 * and only for protection: implementations must not log, cache or export them.
 *
 * Production implementations: an OS credential store, a hardware-backed/Keystore wrapping key
 * (Android adapter, later phase) or [us.voidpoint.arqs.e2ee.JcaAesGcmKeyProtector] with an
 * independently protected key. Test-only insecure protectors live in `e2ee-testing`.
 */
public interface KeyProtector {
    @Throws(KeyUnavailableException::class)
    public fun wrap(plaintext: ByteArray, associatedData: ByteArray): ByteArray

    /** Must authenticate [associatedData]; tampering must throw with permanent = true. */
    @Throws(KeyUnavailableException::class)
    public fun unwrap(wrapped: ByteArray, associatedData: ByteArray): ByteArray
}

/**
 * Key storage failure. [permanent] = true means the key is confirmed lost/invalidated/tampered
 * (terminal IDENTITY_UNAVAILABLE); false means temporarily unavailable (e.g. locked keystore).
 */
public class KeyUnavailableException @JvmOverloads constructor(
    public val permanent: Boolean,
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)
