package us.voidpoint.arqs.e2ee.android.testkit

import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import us.voidpoint.arqs.e2ee.AcceptanceHandler
import us.voidpoint.arqs.e2ee.E2eeClock
import us.voidpoint.arqs.e2ee.MonotonicTime
import us.voidpoint.arqs.e2ee.android.KeystoreKeyException
import us.voidpoint.arqs.e2ee.android.KeystorePolicy
import us.voidpoint.arqs.e2ee.android.SqliteStoreTransaction
import us.voidpoint.arqs.e2ee.android.WrappingKeyInfo
import us.voidpoint.arqs.e2ee.android.WrappingKeySource
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.AEADBadTagException
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/* TEST-ONLY helpers shared by JVM (Robolectric) and instrumented tests. */

fun hex(s: String): ByteArray {
    require(s.length % 2 == 0)
    return ByteArray(s.length / 2) { i -> s.substring(2 * i, 2 * i + 2).toInt(16).toByte() }
}

fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it.toInt() and 0xff) }

fun parseJson(text: String): JsonObject = JsonParser.parseString(text).asJsonObject

fun JsonObject.str(k: String): String = this[k].asString
fun JsonObject.bin(k: String): ByteArray = hex(this[k].asString)
fun JsonObject.obj(k: String): JsonObject = this[k].asJsonObject
fun JsonElement.o(): JsonObject = asJsonObject

/** Controllable clock; starts at real wall time so invitation records look ordinary. */
class FakeClock(@Volatile var wall: Long = System.currentTimeMillis()) : E2eeClock {
    @Volatile var mono: Long = 5_000_000_000L
    @Volatile var domain: String? = "test-boot"
    fun advance(ms: Long) { wall += ms; mono += ms * 1_000_000 }
    override fun wallMillis(): Long = wall
    override fun monotonic(): MonotonicTime? = domain?.let { MonotonicTime(it, mono) }
}

/** TEST-ONLY software key source (JVM): same GCM code path as Keystore, keys in memory. */
internal class SoftwareKeySource : WrappingKeySource {
    val keys = ConcurrentHashMap<String, SecretKey>()
    @Volatile var unavailable = false
    /** AR-05 fake: lookups answer "not found" although the key exists (busy daemon). */
    @Volatile var lookupReturnsNull = false
    /** AR-06 fake: lookups fail with "user authentication required". */
    @Volatile var authRequired = false
    /** AR-06 fake: device lock state reported to the protector (null = unknown). */
    @Volatile var unlocked: Boolean? = null

    class TestAuthRequired : java.security.GeneralSecurityException("test: user authentication required")

    override fun create(alias: String, policy: KeystorePolicy): SecretKey {
        if (unavailable) throw java.security.ProviderException("test: keystore unavailable")
        val g = KeyGenerator.getInstance("AES"); g.init(256)
        return g.generateKey().also { keys[alias] = it }
    }

    override fun get(alias: String): SecretKey? {
        if (unavailable) throw java.security.ProviderException("test: keystore unavailable")
        if (authRequired) throw java.security.UnrecoverableKeyException("test").also { it.initCause(TestAuthRequired()) }
        if (lookupReturnsNull) return null
        return keys[alias]
    }

    override fun deviceUnlocked(): Boolean? = unlocked

    override fun delete(alias: String) { keys.remove(alias) }
    override fun aliases(): List<String> = keys.keys.toList()
    override fun describe(alias: String): WrappingKeyInfo? = keys[alias]?.let { WrappingKeyInfo(alias, false, "SOFTWARE-TEST", false, 256) }
    override fun classify(e: Throwable, phase: WrappingKeySource.Phase): KeystoreKeyException.Reason = when {
        e is AEADBadTagException -> KeystoreKeyException.Reason.TAMPERED
        e.cause is TestAuthRequired -> KeystoreKeyException.Reason.USER_AUTHENTICATION_REQUIRED
        else -> KeystoreKeyException.Reason.KEYSTORE_UNAVAILABLE
    }
}

/** Application inbox table written inside the acceptance transaction (same DB as the replay ledger). */
object TestInboxTable {
    const val CREATE = "CREATE TABLE IF NOT EXISTS app_inbox (message_id BLOB PRIMARY KEY NOT NULL, payload BLOB NOT NULL)"

    fun handler(failWith: Exception? = null): AcceptanceHandler = AcceptanceHandler { tx, m ->
        val sql = (tx as SqliteStoreTransaction).sql
        sql.execute(CREATE, emptyArray())
        sql.insert("INSERT INTO app_inbox (message_id, payload) VALUES (?, ?)", arrayOf(m.messageId.toByteArray(), m.payload()))
        if (failWith != null) throw failWith
    }
}
