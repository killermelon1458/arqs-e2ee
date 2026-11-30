package us.voidpoint.arqs.e2ee.android

/**
 * Optional restrictions for the Android Keystore wrapping key. The default requires NO user
 * authentication: the wrapping key is used once per process start (when the identity is loaded),
 * never per message, so background delivery works whenever the device has been unlocked once since
 * boot (credential-encrypted storage).
 *
 * Restrictions apply when a NEW wrapping key is generated (identity creation/reset); existing keys
 * keep the policy they were created with.
 *
 * Trade-offs (the application chooses):
 *  - [userAuthenticationValiditySeconds] > 0: the key is usable only for that many seconds after the
 *    user unlocks the device (PIN/pattern/password or strong biometric). Loading the identity in the
 *    background later fails with TRANSIENT `KEY_UNAVAILABLE` ([KeystoreKeyException.Reason.USER_AUTHENTICATION_REQUIRED])
 *    until the user authenticates. Removing the secure lock screen permanently invalidates the key
 *    ([KeystoreKeyException.Reason.KEY_INVALIDATED]) and therefore the identity: re-pairing is required.
 *    Requires a secure lock screen at key generation.
 *  - [unlockedDeviceRequired] (API 28+): the key is unusable while the device is locked. Below API
 *    28 the platform cannot enforce it, so the protector factories REFUSE such a policy
 *    (IllegalArgumentException) instead of silently ignoring it (AR-07).
 *  - [preferStrongBox] (API 28+): try a StrongBox-backed key first and fall back to the default
 *    (TEE or software, device dependent) if StrongBox is unavailable.
 *
 * Whatever the policy, only the AES wrapping key lives in Keystore. The X25519/Ed25519 private keys
 * are decrypted into process memory for provider operations; they are NOT hardware-backed.
 */
public class KeystorePolicy private constructor(b: Builder) {
    public val userAuthenticationValiditySeconds: Int = b.userAuthenticationValiditySeconds
    public val unlockedDeviceRequired: Boolean = b.unlockedDeviceRequired
    public val preferStrongBox: Boolean = b.preferStrongBox

    public val requiresUserAuthentication: Boolean get() = userAuthenticationValiditySeconds > 0

    public class Builder internal constructor() {
        internal var userAuthenticationValiditySeconds = 0
        internal var unlockedDeviceRequired = false
        internal var preferStrongBox = false

        /** 0 (default) = no user authentication. Otherwise seconds of validity after device unlock. */
        public fun userAuthenticationValiditySeconds(seconds: Int): Builder = apply {
            require(seconds >= 0) { "seconds must be >= 0" }
            userAuthenticationValiditySeconds = seconds
        }

        public fun unlockedDeviceRequired(v: Boolean): Builder = apply { unlockedDeviceRequired = v }
        public fun preferStrongBox(v: Boolean): Builder = apply { preferStrongBox = v }
        public fun build(): KeystorePolicy = KeystorePolicy(this)
    }

    override fun toString(): String =
        "KeystorePolicy(authSeconds=$userAuthenticationValiditySeconds, unlockedDeviceRequired=$unlockedDeviceRequired, preferStrongBox=$preferStrongBox)"

    public companion object {
        @JvmStatic public fun builder(): Builder = Builder()

        /** No user authentication, no unlocked-device requirement, no StrongBox preference. */
        @JvmStatic public fun defaults(): KeystorePolicy = Builder().build()
    }
}
