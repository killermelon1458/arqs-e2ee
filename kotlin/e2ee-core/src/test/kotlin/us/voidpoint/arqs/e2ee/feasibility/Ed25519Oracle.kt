package us.voidpoint.arqs.e2ee.feasibility

import java.math.BigInteger
import java.security.MessageDigest

/**
 * TEST-ONLY slow BigInteger model of the PROTOCOL_V1.md §5.1 Ed25519 acceptance predicate.
 *
 * It exists solely as an independent oracle to compute the *expected* policy outcome for
 * published edge-case vectors (Wycheproof, speccheck), so provider behaviour can be compared
 * against the normative predicate. It is never used by production code and is not constant time.
 */
object Ed25519Oracle {
    private val p: BigInteger = BigInteger.ONE.shiftLeft(255) - BigInteger.valueOf(19)
    private val L: BigInteger = BigInteger.ONE.shiftLeft(252) + BigInteger("27742317777372353535851937790883648493")
    private val d: BigInteger = BigInteger("-121665").multiply(BigInteger("121666").modInverse(p)).mod(p)
    private val sqrtM1: BigInteger = BigInteger.TWO.modPow((p - BigInteger.ONE).divide(BigInteger.valueOf(4)), p)
    private val O = Pt(BigInteger.ZERO, BigInteger.ONE)
    private val B: Pt by lazy {
        val y = BigInteger.valueOf(4).multiply(BigInteger.valueOf(5).modInverse(p)).mod(p)
        val e = le(y); decode(e)!!
    }

    data class Pt(val x: BigInteger, val y: BigInteger)
    data class Verdict(val canonicalA: Boolean, val canonicalR: Boolean, val smallA: Boolean, val smallR: Boolean,
                       val sInRange: Boolean, val cofactorless: Boolean, val cofactored: Boolean) {
        val policyAccept get() = canonicalA && canonicalR && !smallA && !smallR && sInRange && cofactorless
    }

    private fun le(v: BigInteger): ByteArray = v.toByteArray().reversedArray().copyOf(32)

    fun decode(e: ByteArray): Pt? {
        if (e.size != 32) return null
        val b = e.copyOf(); val sign = (b[31].toInt() shr 7) and 1; b[31] = (b[31].toInt() and 0x7f).toByte()
        val y = BigInteger(1, b.reversedArray()); if (y >= p) return null
        val u = (y * y - BigInteger.ONE).mod(p); val v = (d * y * y + BigInteger.ONE).mod(p)
        val x2 = u * v.modInverse(p) % p
        var x = x2.modPow((p + BigInteger.valueOf(3)).divide(BigInteger.valueOf(8)), p)
        if ((x * x - x2).mod(p) != BigInteger.ZERO) x = x * sqrtM1 % p
        if ((x * x - x2).mod(p) != BigInteger.ZERO) return null
        if (x == BigInteger.ZERO && sign == 1) return null
        if (x.testBit(0) != (sign == 1)) x = p - x
        return Pt(x, y)
    }

    fun add(a: Pt, b: Pt): Pt {
        val t = d * a.x * b.x * a.y * b.y % p
        val x3 = (a.x * b.y + b.x * a.y) * (BigInteger.ONE + t).mod(p).modInverse(p)
        val y3 = (a.y * b.y + a.x * b.x) * (BigInteger.ONE - t).mod(p).modInverse(p)
        return Pt(x3.mod(p), y3.mod(p))
    }

    fun mul(k: BigInteger, P: Pt): Pt {
        var r = O; var q = P; var n = k
        while (n.signum() > 0) { if (n.testBit(0)) r = add(r, q); q = add(q, q); n = n.shiftRight(1) }
        return r
    }

    private fun isSmall(P: Pt) = mul(BigInteger.valueOf(8), P) == O

    fun encode(P: Pt): ByteArray {
        val b = le(P.y); if (P.x.testBit(0)) b[31] = (b[31].toInt() or 0x80).toByte(); return b
    }

    /** TEST-ONLY: an RFC 8032-valid signature with an arbitrary (non-deterministic) nonce r. */
    fun signWithNonce(seed: ByteArray, msg: ByteArray, r: BigInteger): ByteArray {
        val h = MessageDigest.getInstance("SHA-512").digest(seed)
        val a0 = h.copyOfRange(0, 32); a0[0] = (a0[0].toInt() and 248).toByte(); a0[31] = ((a0[31].toInt() and 127) or 64).toByte()
        val a = BigInteger(1, a0.reversedArray())
        val A = encode(mul(a, B)); val R = encode(mul(r.mod(L), B))
        val k = BigInteger(1, MessageDigest.getInstance("SHA-512").apply { update(R); update(A); update(msg) }.digest().reversedArray()).mod(L)
        val s = (r + k * a).mod(L)
        return R + le(s)
    }

    fun evaluate(pk: ByteArray, msg: ByteArray, sig: ByteArray): Verdict {
        if (pk.size != 32 || sig.size != 64) return Verdict(false, false, false, false, false, false, false)
        val A = decode(pk); val Rb = sig.copyOfRange(0, 32); val R = decode(Rb)
        val s = BigInteger(1, sig.copyOfRange(32, 64).reversedArray())
        if (A == null || R == null) return Verdict(A != null, R != null, false, false, s < L, false, false)
        val h = MessageDigest.getInstance("SHA-512").apply { update(Rb); update(pk); update(msg) }.digest()
        val k = BigInteger(1, h.reversedArray()).mod(L)
        val lhs = mul(s, B); val rhs = add(R, mul(k, A))
        val eight = BigInteger.valueOf(8)
        return Verdict(true, true, isSmall(A), isSmall(R), s < L, lhs == rhs, mul(eight, lhs) == mul(eight, rhs))
    }
}
