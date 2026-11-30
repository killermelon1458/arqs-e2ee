package us.voidpoint.arqs.e2ee

/**
 * Local policy limits (PROTOCOL_V1.md §10, §8.2). Not negotiated on the wire. Immutable; build with
 * [builder] (Java) or use [defaults].
 */
public class E2eeConfig private constructor(b: Builder) {
    public val maxPayloadBytes: Int = b.maxPayloadBytes
    public val defaultInvitationLifetimeMillis: Long = b.defaultInvitationLifetimeMillis
    public val maxPendingInvitations: Int = b.maxPendingInvitations
    public val maxRelationships: Int = b.maxRelationships
    public val maxDeferredEntries: Int = b.maxDeferredEntries
    public val maxDeferredBytes: Long = b.maxDeferredBytes
    public val maxDeferralMillis: Long = b.maxDeferralMillis

    /** Envelope and decrypted signed-message bound: payload + 1,024, overflow-checked. */
    public val maxEnvelopeBytes: Int = try {
        Math.addExact(maxPayloadBytes, 1024)
    } catch (e: ArithmeticException) {
        throw E2eeException(ErrorCategory.INVALID_ARGUMENT, "payload limit overflows")
    }

    public class Builder internal constructor() {
        @get:JvmSynthetic @set:JvmSynthetic internal var maxPayloadBytes = 1_048_576
        @get:JvmSynthetic @set:JvmSynthetic internal var defaultInvitationLifetimeMillis = 24L * 3600 * 1000
        @get:JvmSynthetic @set:JvmSynthetic internal var maxPendingInvitations = 16
        @get:JvmSynthetic @set:JvmSynthetic internal var maxRelationships = 1024
        @get:JvmSynthetic @set:JvmSynthetic internal var maxDeferredEntries = 32
        @get:JvmSynthetic @set:JvmSynthetic internal var maxDeferredBytes = 8L * 1024 * 1024
        @get:JvmSynthetic @set:JvmSynthetic internal var maxDeferralMillis = 24L * 3600 * 1000

        public fun maxPayloadBytes(v: Int): Builder = apply { require(v in 0..(Int.MAX_VALUE - 1024)) { "maxPayloadBytes" }; maxPayloadBytes = v }
        public fun defaultInvitationLifetimeMillis(v: Long): Builder = apply { require(v > 0) { "lifetime" }; defaultInvitationLifetimeMillis = v }
        public fun maxPendingInvitations(v: Int): Builder = apply { require(v > 0); maxPendingInvitations = v }
        public fun maxRelationships(v: Int): Builder = apply { require(v > 0); maxRelationships = v }
        public fun maxDeferredEntries(v: Int): Builder = apply { require(v >= 0); maxDeferredEntries = v }
        public fun maxDeferredBytes(v: Long): Builder = apply { require(v >= 0); maxDeferredBytes = v }
        public fun maxDeferralMillis(v: Long): Builder = apply { require(v > 0); maxDeferralMillis = v }
        public fun build(): E2eeConfig = E2eeConfig(this)
    }

    public companion object {
        @JvmStatic public fun builder(): Builder = Builder()
        @JvmStatic public fun defaults(): E2eeConfig = Builder().build()
    }
}
