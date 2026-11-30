package us.voidpoint.arqs.e2ee.testing

import us.voidpoint.arqs.e2ee.store.KeyProtector
import us.voidpoint.arqs.e2ee.store.KeyUnavailableException
import java.security.MessageDigest

/**
 * TEST-ONLY, INSECURE: stores private keys in the clear (with an associated-data check so binding
 * and tamper paths can be tested). Never use outside tests and the interop CLI.
 */
public class InsecureTestKeyProtector : KeyProtector {
    @Volatile public var temporarilyUnavailable: Boolean = false
    @Volatile public var permanentlyLost: Boolean = false

    private fun h(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b)

    override fun wrap(plaintext: ByteArray, associatedData: ByteArray): ByteArray {
        if (temporarilyUnavailable) throw KeyUnavailableException(false, "test: unavailable")
        return MAGIC + h(associatedData) + plaintext
    }

    override fun unwrap(wrapped: ByteArray, associatedData: ByteArray): ByteArray {
        if (temporarilyUnavailable) throw KeyUnavailableException(false, "test: unavailable")
        if (permanentlyLost) throw KeyUnavailableException(true, "test: key lost")
        if (wrapped.size < MAGIC.size + 32 || !wrapped.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) {
            throw KeyUnavailableException(true, "test: malformed")
        }
        if (!wrapped.copyOfRange(MAGIC.size, MAGIC.size + 32).contentEquals(h(associatedData))) {
            throw KeyUnavailableException(true, "test: associated data mismatch")
        }
        return wrapped.copyOfRange(MAGIC.size + 32, wrapped.size)
    }

    override fun toString(): String = "InsecureTestKeyProtector"

    private companion object {
        val MAGIC = "TEST-ONLY-INSECURE-KEYS-V1:".toByteArray()
    }
}
