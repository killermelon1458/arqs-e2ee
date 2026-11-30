package us.voidpoint.arqs.e2ee.testing

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import org.bouncycastle.crypto.hpke.HPKE
import us.voidpoint.arqs.e2ee.store.KeyProtector
import us.voidpoint.arqs.e2ee.store.KeyUnavailableException
import java.security.MessageDigest

/** TEST-ONLY helpers shared by the SCHEMA.md fixture generator and verifier. */
public object VectorSupport {
    /** `test-vectors/v1/SCHEMA.md`: every private value is SHA-256(prefix || label) (extended with "#i"). */
    public const val SEED_PREFIX: String = "arqs-e2ee-v1 PUBLIC TEST-ONLY fixture seed:"

    /** Fixed test epoch (ms) used for every fixture receiver state. */
    public const val T0: Long = 1_800_000_000_000L

    @JvmStatic
    public fun seed(label: String, n: Int = 32): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        var i = 0
        while (out.size() < n) {
            val md = MessageDigest.getInstance("SHA-256")
            md.update(SEED_PREFIX.toByteArray(Charsets.UTF_8))
            md.update(label.toByteArray(Charsets.UTF_8))
            if (i > 0) md.update("#$i".toByteArray(Charsets.US_ASCII))
            out.write(md.digest()); i++
        }
        return out.toByteArray().copyOf(n)
    }

    @JvmStatic public fun hex(b: ByteArray): String = us.voidpoint.arqs.e2ee.testing.hex(b)

    /** Strict lowercase hex (fixture convention); throws on anything else. */
    @JvmStatic
    public fun unhex(s: String): ByteArray {
        require(s.length % 2 == 0 && s.all { it in '0'..'9' || it in 'a'..'f' }) { "fixture hex must be lowercase hex" }
        return ByteArray(s.length / 2) { ((Character.digit(s[2 * it], 16) shl 4) or Character.digit(s[2 * it + 1], 16)).toByte() }
    }

    private fun bcHpke() = HPKE(HPKE.mode_base, HPKE.kem_X25519_SHA256, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)

    /** RFC 9180 DeriveKeyPair(ikmE) for DHKEM(X25519): returns (skE, pkE). TEST-ONLY (BouncyCastle). */
    @JvmStatic
    public fun deriveEphemeral(ikmE: ByteArray): Pair<ByteArray, ByteArray> {
        val bc = bcHpke(); val kp = bc.deriveKeyPair(ikmE)
        return bc.serializePrivateKey(kp.private) to bc.serializePublicKey(kp.public)
    }

    /**
     * Deterministic RFC 9180 Base-mode single-shot seal with ephemeral key DeriveKeyPair(ikmE) and
     * the given AAD (V1 uses empty AAD). TEST-ONLY: the production library never exposes this.
     */
    @JvmStatic
    @JvmOverloads
    public fun deterministicSeal(
        recipientX25519: ByteArray, info: ByteArray, plaintext: ByteArray, ikmE: ByteArray, aad: ByteArray = ByteArray(0),
    ): Pair<ByteArray, ByteArray> {
        val bc = bcHpke()
        val ctx = bc.setupBaseS(bc.deserializePublicKey(recipientX25519), info, bc.deriveKeyPair(ikmE))
        return ctx.encapsulation to ctx.seal(aad, plaintext)
    }

    /** Resolves a SCHEMA `input_ref` such as `valid.messages[0].envelope` against `{"valid": valid}`. */
    @JvmStatic
    public fun resolve(valid: JsonObject, ref: String): JsonElement {
        var cur: JsonElement = JsonObject().apply { add("valid", valid) }
        for (part in ref.split('.')) {
            val name = part.substringBefore('[')
            if (name.isNotEmpty()) cur = (cur as? JsonObject)?.get(name) ?: throw IllegalArgumentException("unresolvable ref $ref")
            var rest = part.substring(name.length)
            while (rest.startsWith("[")) {
                val idx = rest.substring(1, rest.indexOf(']')).toInt()
                cur = (cur as? JsonArray)?.get(idx) ?: throw IllegalArgumentException("unresolvable ref $ref")
                rest = rest.substring(rest.indexOf(']') + 1)
            }
            require(rest.isEmpty()) { "malformed ref $ref" }
        }
        return cur
    }
}

/**
 * TEST-ONLY, INSECURE key protector that serves ONE fixed, publicly known identity (fixture keys
 * from `test-vectors/v1`). It lets the production engine be loaded with the fixture identity
 * without any test hook in e2ee-core. The blob layout (version 1 || X25519 private || Ed25519 seed)
 * mirrors the engine's private-key blob; E2ee.load cross-checks the derived public keys against the
 * identity record, so a mismatch is detected rather than silently accepted.
 */
public class FixedKeysTestProtector(x25519Private: ByteArray, ed25519Seed: ByteArray) : KeyProtector {
    private val blob: ByteArray = byteArrayOf(1) + x25519Private + ed25519Seed

    init { require(x25519Private.size == 32 && ed25519Seed.size == 32) }

    override fun wrap(plaintext: ByteArray, associatedData: ByteArray): ByteArray = MARKER.copyOf()

    override fun unwrap(wrapped: ByteArray, associatedData: ByteArray): ByteArray {
        if (!wrapped.contentEquals(MARKER)) throw KeyUnavailableException(true, "test: not a fixed-key marker")
        return blob.copyOf()
    }

    override fun toString(): String = "FixedKeysTestProtector"

    public companion object {
        /** Opaque value stored in the identity record in place of a protected key blob. */
        @JvmField public val MARKER: ByteArray = "TEST-ONLY-FIXED-FIXTURE-KEYS".toByteArray()
    }
}
