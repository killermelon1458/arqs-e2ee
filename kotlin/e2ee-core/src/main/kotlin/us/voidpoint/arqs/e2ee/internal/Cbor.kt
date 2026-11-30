package us.voidpoint.arqs.e2ee.internal

import us.voidpoint.arqs.e2ee.ErrorCategory
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

/** Thrown by the codec; always mapped to a structured, secret-free [us.voidpoint.arqs.e2ee.E2eeException]. */
internal class CodecException(val category: ErrorCategory, message: String) : Exception(message) {
    override fun fillInStackTrace(): Throwable = this
}

internal fun invalid(msg: String): Nothing = throw CodecException(ErrorCategory.INVALID_ARTIFACT, msg)

/**
 * Minimal deterministic CBOR writer (RFC 8949 §4.2.1) for the fixed shapes in PROTOCOL_V1.md
 * Appendix A: definite-length arrays, unsigned/negative integers, byte strings, ASCII text strings
 * and one tag. Always emits the shortest head encoding.
 */
internal class CborWriter(initial: Int = 128) {
    private val out = ByteArrayOutputStream(initial)

    private fun head(major: Int, value: Long): CborWriter {
        require(value >= 0)
        val m = major shl 5
        when {
            value < 24 -> out.write(m or value.toInt())
            value <= 0xff -> { out.write(m or 24); out.write(value.toInt()) }
            value <= 0xffff -> { out.write(m or 25); for (s in intArrayOf(8, 0)) out.write((value shr s).toInt() and 0xff) }
            value <= 0xffffffffL -> { out.write(m or 26); for (s in intArrayOf(24, 16, 8, 0)) out.write((value shr s).toInt() and 0xff) }
            else -> { out.write(m or 27); for (s in 56 downTo 0 step 8) out.write((value shr s).toInt() and 0xff) }
        }
        return this
    }

    fun uint(v: Long): CborWriter = head(0, v)
    fun array(n: Int): CborWriter = head(4, n.toLong())
    fun tag(t: Long): CborWriter = head(6, t)
    fun bytes(b: ByteArray): CborWriter { head(2, b.size.toLong()); out.write(b, 0, b.size); return this }
    fun text(s: String): CborWriter {
        val b = s.toByteArray(StandardCharsets.UTF_8)
        head(3, b.size.toLong()); out.write(b, 0, b.size); return this
    }
    /** Appends bytes that are already a complete canonical CBOR item. */
    fun raw(b: ByteArray): CborWriter { out.write(b, 0, b.size); return this }
    fun toByteArray(): ByteArray = out.toByteArray()
}

/**
 * Strict, bounded, schema-driven CBOR reader. It only offers "expect X" operations for the
 * shapes the protocol defines; there is no generic tree parser. Every read:
 *  - rejects indefinite lengths, reserved additional-info values and non-shortest heads;
 *  - rejects any major type other than the one expected (so floats/simple values, maps and tags
 *    can only appear where explicitly expected);
 *  - checks a declared length against the remaining input *before* allocating.
 */
internal class CborReader(private val buf: ByteArray, private var pos: Int = 0, private val end: Int = buf.size) {

    val position: Int get() = pos

    private fun u8(): Int {
        if (pos >= end) invalid("truncated")
        return buf[pos++].toInt() and 0xff
    }

    /** Reads one item head; returns (major, argument). Argument is capped at Long.MAX_VALUE. */
    private fun head(): Pair<Int, Long> {
        val ib = u8()
        val major = ib ushr 5
        val ai = ib and 0x1f
        val v: Long = when {
            ai < 24 -> ai.toLong()
            ai == 24 -> u8().toLong().also { if (it < 24) invalid("non-shortest head") }
            ai == 25 -> ((u8().toLong() shl 8) or u8().toLong()).also { if (it <= 0xff) invalid("non-shortest head") }
            ai == 26 -> {
                var x = 0L; repeat(4) { x = (x shl 8) or u8().toLong() }
                if (x <= 0xffff) invalid("non-shortest head"); x
            }
            ai == 27 -> {
                var x = 0L; repeat(8) { x = (x shl 8) or u8().toLong() }
                if (x < 0) invalid("integer argument out of supported range") // >= 2^63
                if (x <= 0xffffffffL) invalid("non-shortest head")
                x
            }
            else -> invalid("indefinite or reserved length") // 28..31
        }
        if (major == 7) invalid("floating-point/simple value not allowed")
        return major to v
    }

    private fun expectMajor(major: Int): Long {
        val (m, v) = head()
        if (m != major) invalid("unexpected CBOR type")
        return v
    }

    fun expectArray(n: Int) { if (expectMajor(4) != n.toLong()) invalid("wrong array length") }

    /** Reads an array head and returns its length (bounded by [max]). */
    fun readArrayLength(max: Int): Int {
        val v = expectMajor(4)
        if (v > max) invalid("wrong array length")
        return v.toInt()
    }

    fun expectTag(t: Long) { if (expectMajor(6) != t) invalid("unexpected tag") }

    fun readUint(): Long = expectMajor(0)

    /** Reads an integer of either sign; returns null if it is negative (callers only need uint). */
    fun peekIsUint(): Boolean = pos < end && ((buf[pos].toInt() and 0xff) ushr 5) == 0

    fun expectEmptyMap() { if (expectMajor(5) != 0L) invalid("unexpected map entries") }

    /** Byte string whose length must lie in [min, max]; length is validated before allocation. */
    fun readBytes(min: Int, max: Int): ByteArray {
        val len = expectMajor(2)
        if (len < min || len > max) invalid("byte string length out of range")
        if (len > (end - pos).toLong()) invalid("truncated byte string")
        val out = buf.copyOfRange(pos, pos + len.toInt())
        pos += len.toInt()
        return out
    }

    fun readBytesExact(n: Int): ByteArray = readBytes(n, n)

    /**
     * Returns (offset, length) of a byte string's content in the underlying buffer without copying,
     * for exact embedded payload handling. Length bounded by [max].
     */
    fun readBytesSpan(min: Int, max: Int): IntArray {
        val len = expectMajor(2)
        if (len < min || len > max) invalid("byte string length out of range")
        if (len > (end - pos).toLong()) invalid("truncated byte string")
        val span = intArrayOf(pos, len.toInt())
        pos += len.toInt()
        return span
    }

    /** Text string with strict UTF-8 validation, at most [maxBytes] encoded bytes. */
    fun readText(maxBytes: Int): String {
        val len = expectMajor(3)
        if (len > maxBytes) invalid("text string too long")
        if (len > (end - pos).toLong()) invalid("truncated text string")
        val dec = StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
        val s = try {
            dec.decode(ByteBuffer.wrap(buf, pos, len.toInt())).toString()
        } catch (e: CharacterCodingException) {
            invalid("invalid UTF-8")
        }
        pos += len.toInt()
        return s
    }

    fun expectText(literal: String) {
        if (readText(literal.length + 64) != literal) invalid("unexpected literal")
    }

    fun expectEnd() { if (pos != end) invalid("trailing bytes") }
}
