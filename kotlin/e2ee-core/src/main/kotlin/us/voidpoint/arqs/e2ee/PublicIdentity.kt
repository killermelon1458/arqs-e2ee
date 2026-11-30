package us.voidpoint.arqs.e2ee

import us.voidpoint.arqs.e2ee.internal.Wire

/**
 * Public identity `[1, x25519_public, ed25519_public]` (PROTOCOL_V1.md §5.1) and its fingerprint.
 * Contains public values only. Instances obtained from this library have passed the strict §5.1
 * key checks; [of] performs the X25519 and Ed25519 encoding checks on arbitrary input.
 */
public class PublicIdentity private constructor(x25519: ByteArray, ed25519: ByteArray) {
    private val x: ByteArray = x25519.copyOf()
    private val ed: ByteArray = ed25519.copyOf()

    /** Full 32-byte fingerprint used for every trust comparison. */
    public val identityId: IdentityId = IdentityId(Wire.identityId(x, ed))

    public fun x25519PublicKey(): ByteArray = x.copyOf()
    public fun ed25519PublicKey(): ByteArray = ed.copyOf()
    @JvmSynthetic internal fun xRaw(): ByteArray = x
    @JvmSynthetic internal fun edRaw(): ByteArray = ed

    /** Canonical CBOR encoding of the identity array. */
    public fun encoded(): ByteArray = Wire.encodeIdentity(x, ed)

    override fun equals(other: Any?): Boolean =
        other is PublicIdentity && other.x.contentEquals(x) && other.ed.contentEquals(ed)
    override fun hashCode(): Int = identityId.hashCode()
    override fun toString(): String = "PublicIdentity(" + identityId.toHex() + ")"

    public companion object {
        /** Validates raw keys per §5.1 (X25519 predicate; Ed25519 canonical, not small-order). */
        @JvmStatic
        public fun of(x25519Public: ByteArray, ed25519Public: ByteArray): PublicIdentity {
            if (!Wire.isAcceptableIdentityKeys(x25519Public, ed25519Public)) {
                throw E2eeException(ErrorCategory.INVALID_KEY, "identity key fails strict validation")
            }
            return PublicIdentity(x25519Public, ed25519Public)
        }

        @JvmSynthetic
        internal fun trusted(x25519Public: ByteArray, ed25519Public: ByteArray) = PublicIdentity(x25519Public, ed25519Public)
    }
}
