package us.voidpoint.arqs.e2ee

import us.voidpoint.arqs.e2ee.internal.Wire
import java.util.Base64

/**
 * Portable pairing-artifact text `e2ee1:<unpadded Base64URL>` (PROTOCOL_V1.md §4.3, §10).
 *
 * Decoding is strict: URL-safe alphabet only, no padding, no interior whitespace, canonical zero
 * unused bits (verified by re-encoding). As an import convenience, leading/trailing ASCII space,
 * tab, CR and LF are trimmed, after bounding the raw input to [MAX_RAW_CHARS] characters with at most
 * [MAX_EXTERIOR_WHITESPACE] trimmed characters. Nothing inside the string is ever corrected.
 */
public object ArtifactText {
    public const val PREFIX: String = "e2ee1:"
    /** 5,462 encoded characters + 6 prefix characters. */
    public const val MAX_TEXT_CHARS: Int = 5468
    public const val MAX_EXTERIOR_WHITESPACE: Int = 256
    public const val MAX_RAW_CHARS: Int = MAX_TEXT_CHARS + MAX_EXTERIOR_WHITESPACE

    private val encoder = Base64.getUrlEncoder().withoutPadding()

    @JvmStatic
    public fun encode(artifactBytes: ByteArray): String {
        if (artifactBytes.isEmpty() || artifactBytes.size > Wire.MAX_ARTIFACT_BYTES) {
            throw E2eeException(ErrorCategory.INVALID_ARGUMENT, "artifact size out of range")
        }
        return PREFIX + encoder.encodeToString(artifactBytes)
    }

    private fun isExteriorWs(c: Char) = c == ' ' || c == '\t' || c == '\r' || c == '\n'

    @JvmStatic
    public fun decode(text: String): ByteArray {
        if (text.length > MAX_RAW_CHARS) throw bad("artifact text too long")
        var start = 0
        var end = text.length
        while (start < end && isExteriorWs(text[start])) start++
        while (end > start && isExteriorWs(text[end - 1])) end--
        if (start + (text.length - end) > MAX_EXTERIOR_WHITESPACE) throw bad("too much surrounding whitespace")
        if (end - start > MAX_TEXT_CHARS) throw bad("artifact text too long")
        if (!text.startsWith(PREFIX, start)) throw bad("missing e2ee1: prefix")
        val body = text.substring(start + PREFIX.length, end)
        if (body.isEmpty() || body.length % 4 == 1) throw bad("invalid Base64URL length")
        for (c in body) {
            val ok = c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' || c == '-' || c == '_'
            if (!ok) throw bad("invalid Base64URL character")
        }
        val decoded = try { Base64.getUrlDecoder().decode(body) } catch (e: IllegalArgumentException) { throw bad("invalid Base64URL") }
        if (encoder.encodeToString(decoded) != body) throw bad("non-canonical Base64URL")
        if (decoded.size > Wire.MAX_ARTIFACT_BYTES) throw bad("artifact too large")
        return decoded
    }

    private fun bad(m: String) = E2eeException(ErrorCategory.INVALID_ARTIFACT, m)
}
