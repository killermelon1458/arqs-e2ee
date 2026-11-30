package us.voidpoint.arqs.e2ee.internal

/**
 * Exact, non-arithmetic supplementary checks required by PROTOCOL_V1.md §5.1.
 *
 * These are byte/integer comparisons against fixed constants only. They never mask, reduce or
 * otherwise normalize an input; a value that fails is rejected. The cryptographic operations
 * themselves (X25519/HPKE, the Ed25519 verification equation) are always performed by the
 * maintained provider. All inputs here are public values, so variable-time comparison is fine.
 */
internal object X25519Policy {
    /** The five canonical u-coordinates whose X25519 output with any clamped scalar is all-zero. */
    private val LOW_ORDER: List<ByteArray> = listOf(
        "0000000000000000000000000000000000000000000000000000000000000000", // u = 0
        "0100000000000000000000000000000000000000000000000000000000000000", // u = 1
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // u = p - 1
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", // order 8
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157", // order 8
    ).map(Hex::decode)

    /** §5.1: exactly 32 bytes, bit 255 clear, u < p, not one of the canonical low-order points. */
    fun isAcceptable(u: ByteArray?): Boolean {
        if (u == null || u.size != 32) return false
        if ((u[31].toInt() and 0x80) != 0) return false
        if (!Field.isCanonical255(u)) return false
        return LOW_ORDER.none { it.contentEquals(u) }
    }

    internal fun lowOrderForTest(): List<ByteArray> = LOW_ORDER.map { it.copyOf() }
}

internal object Ed25519Policy {
    /**
     * Canonical encodings of the eight points P with [8]P = identity (the full 8-torsion subgroup).
     * Non-canonical encodings of these points are already rejected by the canonical-encoding check.
     */
    private val SMALL_ORDER: List<ByteArray> = listOf(
        "0100000000000000000000000000000000000000000000000000000000000000", // identity (0, 1)
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // (0, -1), order 2
        "0000000000000000000000000000000000000000000000000000000000000000", // y = 0, order 4
        "0000000000000000000000000000000000000000000000000000000000000080", // y = 0, order 4
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85", // order 8
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", // order 8
    ).map(Hex::decode)

    /** L = 2^252 + 27742317777372353535851937790883648493, little-endian. */
    private val L: ByteArray = Hex.decode("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")

    /**
     * Point-encoding checks for a 32-byte Edwards point encoding (A or R): y < p, sign bit not set
     * when x = 0 (x = 0 exactly when y = 1 or y = p - 1), and not small-order. Existence of x is
     * checked by the provider (decoding of A; R is compared against a canonical encoding).
     */
    fun isAcceptablePoint(e: ByteArray?): Boolean {
        if (e == null || e.size != 32) return false
        val y = e.copyOf(); y[31] = (y[31].toInt() and 0x7f).toByte()
        if (!Field.isCanonical255(y)) return false
        val signSet = (e[31].toInt() and 0x80) != 0
        if (signSet && (isOne(y) || isPMinusOne(y))) return false
        return SMALL_ORDER.none { it.contentEquals(e) }
    }

    /** 0 <= S < L, S little-endian unsigned. */
    fun isCanonicalScalar(s: ByteArray, off: Int): Boolean {
        for (i in 31 downTo 0) {
            val a = s[off + i].toInt() and 0xff
            val b = L[i].toInt() and 0xff
            if (a < b) return true
            if (a > b) return false
        }
        return false // S == L
    }

    /** All §5.1 byte-level predicates for public key A and signature R||S. */
    fun precheck(publicKey: ByteArray?, signature: ByteArray?): Boolean {
        if (publicKey == null || signature == null) return false
        if (publicKey.size != 32 || signature.size != 64) return false
        if (!isAcceptablePoint(publicKey)) return false
        if (!isAcceptablePoint(signature.copyOfRange(0, 32))) return false
        return isCanonicalScalar(signature, 32)
    }

    private fun isOne(y: ByteArray) = y[0].toInt() == 1 && (1 until 32).all { y[it].toInt() == 0 }
    private fun isPMinusOne(y: ByteArray) =
        (y[0].toInt() and 0xff) == 0xec && (1 until 31).all { (y[it].toInt() and 0xff) == 0xff } && y[31].toInt() == 0x7f

    internal fun smallOrderEncodingsForTest(): List<ByteArray> = SMALL_ORDER.map { it.copyOf() }
}

internal object Field {
    /** True if the 32-byte little-endian value (top bit must already be clear) is < p = 2^255 - 19. */
    fun isCanonical255(v: ByteArray): Boolean {
        if ((v[31].toInt() and 0xff) != 0x7f) return (v[31].toInt() and 0x80) == 0
        for (i in 30 downTo 1) if ((v[i].toInt() and 0xff) != 0xff) return true
        return (v[0].toInt() and 0xff) < 0xed
    }
}

internal object Hex {
    private const val DIGITS = "0123456789abcdef"
    fun encode(b: ByteArray): String {
        val sb = StringBuilder(b.size * 2)
        for (x in b) { sb.append(DIGITS[(x.toInt() shr 4) and 0xf]); sb.append(DIGITS[x.toInt() and 0xf]) }
        return sb.toString()
    }
    /** Strict lowercase/uppercase hex decode; returns null on any malformed input. */
    fun decodeOrNull(s: String): ByteArray? {
        if (s.length % 2 != 0) return null
        val out = ByteArray(s.length / 2)
        for (i in out.indices) {
            val h = Character.digit(s[2 * i], 16); val l = Character.digit(s[2 * i + 1], 16)
            if (h < 0 || l < 0 || s[2 * i].code > 0x7f || s[2 * i + 1].code > 0x7f) return null
            out[i] = ((h shl 4) or l).toByte()
        }
        return out
    }
    fun decode(s: String): ByteArray = requireNotNull(decodeOrNull(s)) { "malformed hex" }
}
