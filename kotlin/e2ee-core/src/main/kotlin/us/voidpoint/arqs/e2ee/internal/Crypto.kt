package us.voidpoint.arqs.e2ee.internal

import com.google.crypto.tink.HybridDecrypt
import com.google.crypto.tink.HybridEncrypt
import com.google.crypto.tink.InsecureSecretKeyAccess
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.hybrid.HpkeParameters
import com.google.crypto.tink.hybrid.HpkePrivateKey
import com.google.crypto.tink.hybrid.HpkePublicKey
import com.google.crypto.tink.hybrid.HybridConfig
import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.Ed25519Verify
import com.google.crypto.tink.subtle.X25519
import com.google.crypto.tink.util.Bytes
import com.google.crypto.tink.util.SecretBytes
import java.security.GeneralSecurityException
import java.security.SecureRandom
import java.util.Arrays

/**
 * The only place that touches cryptographic providers (Tink 1.24.0). See docs/feasibility/kotlin.md
 * for the evidence behind each choice. No primitive is implemented here.
 */
internal object Crypto {
    private val random = SecureRandom()

    private val hpkeParams: HpkeParameters by lazy {
        HybridConfig.register()
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.NO_PREFIX)
            .setKemId(HpkeParameters.KemId.DHKEM_X25519_HKDF_SHA256)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_256_GCM)
            .build()
    }

    fun randomBytes(n: Int): ByteArray = ByteArray(n).also { random.nextBytes(it) }

    /** RFC 9180 Base-mode single-shot seal; returns enc(32) || ct. Recipient key must be prevalidated. */
    fun hpkeSeal(recipientX25519: ByteArray, info: ByteArray, plaintext: ByteArray): ByteArray {
        check(X25519Policy.isAcceptable(recipientX25519))
        val pub = HpkePublicKey.create(hpkeParams, Bytes.copyFrom(recipientX25519), null)
        val enc = KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(pub).withRandomId().makePrimary())
            .build().getPrimitive(RegistryConfiguration.get(), HybridEncrypt::class.java)
        // Tink HybridEncrypt: contextInfo = RFC 9180 info, AAD = empty (verified in feasibility tests).
        return enc.encrypt(plaintext, info)
    }

    /** Local key material held in memory for the lifetime of a loaded identity. Never exported. */
    class LocalKeys private constructor(
        private val decrypt: HybridDecrypt,
        private val signer: Ed25519Sign,
        val x25519Public: ByteArray,
        val ed25519Public: ByteArray,
    ) {
        /** Opens enc||ct; returns null on any failure (no detail exposed). Caller prevalidates enc. */
        fun hpkeOpen(encAndCt: ByteArray, info: ByteArray): ByteArray? = try {
            decrypt.decrypt(encAndCt, info)
        } catch (e: GeneralSecurityException) {
            null
        }

        fun sign(message: ByteArray): ByteArray = signer.sign(message)

        override fun toString(): String = "LocalKeys(<redacted>)"

        companion object {
            /** Builds primitives from raw private material; the caller zeroizes its copies. */
            fun fromPrivate(x25519Private: ByteArray, ed25519Seed: ByteArray): LocalKeys {
                val xPub = X25519.publicFromPrivate(x25519Private)
                val edPub = Ed25519Sign.KeyPair.newKeyPairFromSeed(ed25519Seed).publicKey
                val pub = HpkePublicKey.create(hpkeParams, Bytes.copyFrom(xPub), null)
                val priv = HpkePrivateKey.create(pub, SecretBytes.copyFrom(x25519Private, InsecureSecretKeyAccess.get()))
                val dec = KeysetHandle.newBuilder()
                    .addEntry(KeysetHandle.importKey(priv).withRandomId().makePrimary())
                    .build().getPrimitive(RegistryConfiguration.get(), HybridDecrypt::class.java)
                return LocalKeys(dec, Ed25519Sign(ed25519Seed), xPub, edPub)
            }

            /** Generates fresh independent X25519 and Ed25519 private keys (provider CSPRNG). */
            fun generatePrivate(): Pair<ByteArray, ByteArray> {
                val x = X25519.generatePrivateKey()
                val seed = Ed25519Sign.KeyPair.newKeyPair().privateKey
                return x to seed
            }
        }
    }

    /**
     * PROTOCOL_V1.md §5.1 Ed25519 acceptance: exact byte prechecks, then Tink's pure-Java
     * cofactorless verification (the public constructor always uses the pure-Java path).
     */
    fun ed25519Verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (!Ed25519Policy.precheck(publicKey, signature)) return false
        return try {
            Ed25519Verify(publicKey).verify(signature, message)
            true
        } catch (e: GeneralSecurityException) {
            false
        } catch (e: RuntimeException) {
            false
        }
    }

    fun zeroize(vararg arrays: ByteArray?) { for (a in arrays) if (a != null) Arrays.fill(a, 0) }
}
