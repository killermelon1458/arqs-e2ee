package us.voidpoint.arqs.e2ee

import us.voidpoint.arqs.e2ee.store.KeyProtector
import us.voidpoint.arqs.e2ee.store.KeyUnavailableException
import java.security.GeneralSecurityException
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * [KeyProtector] using AES-GCM from the platform JCA provider with a caller-supplied wrapping key
 * (for example one held in an OS credential store or PKCS#11 token). A fresh random 96-bit nonce is
 * used per wrap; the associated data binds the blob to its identity record. Output:
 * `0x01 || nonce(12) || ciphertext||tag`. The security of the private keys at rest is exactly that of
 * [wrappingKey]; a key stored next to the data is not protection.
 */
public class JcaAesGcmKeyProtector(private val wrappingKey: SecretKey) : KeyProtector {
    private val random = SecureRandom()

    override fun wrap(plaintext: ByteArray, associatedData: ByteArray): ByteArray = try {
        val nonce = ByteArray(12).also { random.nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, wrappingKey, GCMParameterSpec(128, nonce))
        c.updateAAD(associatedData)
        byteArrayOf(1) + nonce + c.doFinal(plaintext)
    } catch (e: GeneralSecurityException) {
        throw KeyUnavailableException(false, "wrapping key unavailable", e)
    }

    override fun unwrap(wrapped: ByteArray, associatedData: ByteArray): ByteArray {
        if (wrapped.size < 1 + 12 + 16 || wrapped[0].toInt() != 1) throw KeyUnavailableException(true, "malformed wrapped key")
        return try {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, wrappingKey, GCMParameterSpec(128, wrapped, 1, 12))
            c.updateAAD(associatedData)
            c.doFinal(wrapped, 13, wrapped.size - 13)
        } catch (e: AEADBadTagException) {
            throw KeyUnavailableException(true, "wrapped key failed authentication")
        } catch (e: GeneralSecurityException) {
            throw KeyUnavailableException(false, "wrapping key unavailable", e)
        }
    }

    override fun toString(): String = "JcaAesGcmKeyProtector(<redacted>)"
}
