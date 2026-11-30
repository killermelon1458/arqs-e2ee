package us.voidpoint.arqs.e2ee

/**
 * Structured local error categories (IMPLEMENTATION_PLAN.md "Reference API"). The category for an
 * input violating several rules is implementation-defined; the receive *outcome* classification is
 * normative and is reported separately (see [ReceiveOutcome]).
 */
public enum class ErrorCategory {
    INVALID_ARTIFACT,
    UNSUPPORTED_VERSION,
    UNSUPPORTED_PROFILE,
    INVALID_KEY,
    INVALID_SIGNATURE,
    DECRYPTION_FAILED,
    WRONG_RECIPIENT,
    CONTEXT_MISMATCH,
    PAYLOAD_TOO_LARGE,
    PAIRING_EXPIRED,
    PAIRING_CANCELLED,
    PAIRING_ALREADY_USED,
    PAIRING_CONFLICT,
    UNKNOWN_INVITATION,
    SELF_PAIRING,
    KEY_REUSE,
    APPROVAL_MISMATCH,
    STATE_CHANGED,
    CLOCK_UNRELIABLE,
    LIMIT_EXCEEDED,
    UNKNOWN_PEER,
    PEER_REVOKED,
    MESSAGE_ID_CONFLICT,
    IDENTITY_UNAVAILABLE,
    IDENTITY_NOT_INITIALIZED,
    IDENTITY_ALREADY_EXISTS,
    KEY_UNAVAILABLE,
    STORAGE_FAILURE,
    APPLICATION_FAILURE,
    INVALID_ARGUMENT,
}

/**
 * The single exception type thrown by the public API. Messages are short fixed diagnostics and
 * never contain key material, plaintext or unverified message contents. Do not forward them to
 * remote peers automatically.
 */
public class E2eeException @JvmOverloads constructor(
    public val category: ErrorCategory,
    message: String,
    cause: Throwable? = null,
) : Exception("$category: $message", cause) {
    /** True for TRANSIENT conditions (storage/key unavailability) that may succeed on retry. */
    public val isTransient: Boolean
        get() = category == ErrorCategory.STORAGE_FAILURE || category == ErrorCategory.KEY_UNAVAILABLE
}
