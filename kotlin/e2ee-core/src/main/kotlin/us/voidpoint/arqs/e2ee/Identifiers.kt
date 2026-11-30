package us.voidpoint.arqs.e2ee

import us.voidpoint.arqs.e2ee.internal.Hex

/**
 * Immutable fixed-length binary identifier. Equality compares all bytes; [toHex] is lowercase and
 * diagnostic only (trust comparisons always use the full value).
 */
public abstract class BinaryId internal constructor(bytes: ByteArray, expectedLength: Int) {
    private val value: ByteArray = bytes.copyOf()

    init {
        if (bytes.size != expectedLength) {
            throw E2eeException(ErrorCategory.INVALID_ARGUMENT, "identifier must be $expectedLength bytes")
        }
    }

    /** Defensive copy of the raw bytes. */
    public fun toByteArray(): ByteArray = value.copyOf()
    public fun toHex(): String = Hex.encode(value)
    public fun size(): Int = value.size
    /** Backing array, no copy: Kotlin-internal only. @JvmSynthetic hides it from Java (KR-R6). */
    @JvmSynthetic
    internal fun raw(): ByteArray = value

    override fun equals(other: Any?): Boolean =
        other != null && other.javaClass == javaClass && (other as BinaryId).value.contentEquals(value)
    override fun hashCode(): Int = value.contentHashCode()
    override fun toString(): String = javaClass.simpleName + "(" + toHex() + ")"
}

internal fun parseHex(hex: String, len: Int): ByteArray {
    val b = Hex.decodeOrNull(hex)
    if (b == null || b.size != len) throw E2eeException(ErrorCategory.INVALID_ARGUMENT, "expected $len-byte hex identifier")
    return b
}

/** 32-byte identity fingerprint: H(C(["arqs-e2ee.identity", 1, identity])). */
public class IdentityId(bytes: ByteArray) : BinaryId(bytes, 32) {
    public companion object {
        @JvmStatic public fun fromHex(hex: String): IdentityId = IdentityId(parseHex(hex, 32))
    }
}

/** 32-byte random invitation identifier. */
public class InvitationId(bytes: ByteArray) : BinaryId(bytes, 32) {
    public companion object {
        @JvmStatic public fun fromHex(hex: String): InvitationId = InvitationId(parseHex(hex, 32))
    }
}

/** 32-byte transcript-derived relationship identifier (PROTOCOL_V1.md §6.3). */
public class RelationshipId(bytes: ByteArray) : BinaryId(bytes, 32) {
    public companion object {
        @JvmStatic public fun fromHex(hex: String): RelationshipId = RelationshipId(parseHex(hex, 32))
    }
}

/** 16-byte random message identifier. */
public class MessageId(bytes: ByteArray) : BinaryId(bytes, 16) {
    public companion object {
        @JvmStatic public fun fromHex(hex: String): MessageId = MessageId(parseHex(hex, 16))
    }
}

/** A raw SHA-256 digest (invitation hash, content digest). */
public class Digest32(bytes: ByteArray) : BinaryId(bytes, 32)

/**
 * The application context: case-sensitive ASCII matching `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`.
 * Exactly one immutable context is bound to a local identity and its store.
 */
public class ApplicationContext private constructor(public val value: String) {
    override fun equals(other: Any?): Boolean = other is ApplicationContext && other.value == value
    override fun hashCode(): Int = value.hashCode()
    override fun toString(): String = value

    public companion object {
        @JvmStatic
        public fun isValid(value: String?): Boolean {
            if (value == null || value.isEmpty() || value.length > 128) return false
            for ((i, c) in value.withIndex()) {
                val alnum = c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9'
                if (!(alnum || (i > 0 && (c == '.' || c == '_' || c == '-')))) return false
            }
            return true
        }

        @JvmStatic
        public fun of(value: String): ApplicationContext {
            if (!isValid(value)) throw E2eeException(ErrorCategory.INVALID_ARGUMENT, "invalid application context")
            return ApplicationContext(value)
        }
    }
}
