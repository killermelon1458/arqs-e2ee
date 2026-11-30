package us.voidpoint.arqs.e2ee

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.function.Executable
import us.voidpoint.arqs.e2ee.internal.Crypto
import us.voidpoint.arqs.e2ee.internal.Wire
import us.voidpoint.arqs.e2ee.store.SecurityStore
import us.voidpoint.arqs.e2ee.testing.InMemorySecurityStore
import us.voidpoint.arqs.e2ee.testing.InsecureTestKeyProtector
import us.voidpoint.arqs.e2ee.testing.TestClock

const val CTX = "us.voidpoint.e2ee.test"

class Party(
    val clock: TestClock = TestClock(),
    val store: SecurityStore = InMemorySecurityStore(),
    ctx: String = CTX,
    val config: E2eeConfig = E2eeConfig.defaults(),
) {
    val protector = InsecureTestKeyProtector()
    var e: E2ee = E2ee.initialize(store, protector, ApplicationContext.of(ctx), config, clock)
    fun reload(): E2ee { e = E2ee.load(store, protector, config, clock); return e }
    val id: IdentityId get() = e.identityId

    /** Test-only: the engine's private key holder (reflection), to forge/re-encrypt in negative tests. */
    internal fun keys(): Crypto.LocalKeys = E2ee::class.java.getDeclaredField("keys").let { it.isAccessible = true; it.get(e) as Crypto.LocalKeys }

    /** Test-only: decrypts an envelope addressed to this party, returning the signed message bytes. */
    fun decryptSigned(envelope: ByteArray): ByteArray {
        val env = Wire.decodeEnvelope(envelope, Int.MAX_VALUE - 1)
        return keys().hpkeOpen(env.encAndCt, Wire.hpkeInfo(env.recipientId))!!
    }

    /** Test-only: the raw Ed25519 seed, read back from the insecure test key blob. */
    fun ed25519SeedForTest(): ByteArray {
        val rec = store.inTransaction { it.readIdentity()!! }
        val blob = rec.protectedPrivateKeys
        return blob.copyOfRange(blob.size - 32, blob.size)
    }

    /** Test-only: signs an arbitrary inner-message payload with this party's key. */
    fun signInner(inner: ByteArray): ByteArray = Wire.encodeCoseSign1(inner, keys().sign(Wire.sigStructure(inner)))
}

fun encryptTo(recipient: PublicIdentity, signed: ByteArray): ByteArray =
    Wire.encodeEnvelope(recipient.identityId.raw(), Crypto.hpkeSeal(recipient.xRaw(), Wire.hpkeInfo(recipient.identityId.raw()), signed))

class Paired(val a: Party, val b: Party, val relationshipId: RelationshipId)

fun pair(a: Party, b: Party): Paired {
    val inv = a.e.createInvitation()
    val ii = b.e.inspect(inv.text()) as InspectedInvitation
    val acc = b.e.acceptInvitation(ii, PairingApproval.of(ii.peerIdentityId))
    val ir = a.e.inspect(acc.responseText()) as InspectedResponse
    val done = a.e.completePairing(ir, PairingApproval.of(ir.peerIdentityId))
    assertEquals(acc.relationshipId, done.relationshipId)
    return Paired(a, b, done.relationshipId)
}

fun expectError(category: ErrorCategory, block: () -> Unit): E2eeException {
    val e = assertThrows(E2eeException::class.java, Executable { block() })
    assertEquals(category, e.category, e.message)
    return e
}

fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }
