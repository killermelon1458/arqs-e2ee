package us.voidpoint.arqs.e2ee.testing

import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance
import java.nio.file.Paths
import java.security.Security

/**
 * K-04: Tink selects Conscrypt for X25519 (HPKE KEM) when it is present, which is always the case on
 * Android. This test puts conscrypt-openjdk-uber (TEST-ONLY) on the classpath and installs it as the
 * highest-priority JCA provider, as on Android, then runs the whole SCHEMA corpus (including every
 * key-validation entry and every low-order / non-canonical `enc` envelope) through the production
 * engine. It also records which X25519 implementation Tink actually picked: Conscrypt 2.5.2 for
 * OpenJDK has no XDH, so on the JVM Tink falls back to its pure-Java X25519 even with Conscrypt
 * present, and the Conscrypt XDH path itself can only be exercised on a device (e2ee-android).
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class ConscryptProviderPathTest {
    private lateinit var name: String

    @BeforeAll
    fun install() {
        val p = org.conscrypt.Conscrypt.newProvider()
        name = p.name
        assertTrue(Security.insertProviderAt(p, 1) >= 1)
    }

    @AfterAll
    fun remove() { Security.removeProvider(name) }

    private fun tinkConscryptProvider(): Any? =
        Class.forName("com.google.crypto.tink.internal.ConscryptUtil").getMethod("providerOrNull").invoke(null)

    /** Returns null if Tink's Conscrypt X25519 is usable, else the reason it is not. */
    private fun conscryptX25519Unavailable(): String? = try {
        val m = Class.forName("com.google.crypto.tink.hybrid.internal.X25519Conscrypt").getDeclaredMethod("create")
        m.isAccessible = true
        m.invoke(null)
        null
    } catch (e: java.lang.reflect.InvocationTargetException) {
        e.targetException.javaClass.simpleName + ": " + e.targetException.message
    }

    @Test
    fun corpusPassesWithConscryptInstalledAndProviderPathIsRecorded() {
        assertNotNull(tinkConscryptProvider(), "Tink must detect Conscrypt on the classpath")
        val reason = conscryptX25519Unavailable()
        println("CONSCRYPT ${org.conscrypt.Conscrypt.version().let { "${it.major()}.${it.minor()}.${it.patch()}" }} provider=$name; Tink X25519 path: " +
            (if (reason == null) "Conscrypt XDH" else "pure-Java fallback ($reason)"))
        val tv = Paths.get("../../test-vectors/v1").toAbsolutePath().normalize()
        for (d in listOf(tv, tv.resolve("generated/kotlin"))) {
            val s = SchemaVectors.verifyDirectory(d)
            println("CONSCRYPT verify-vectors $d: passed=${s.passed} failed=${s.failed}")
            assertTrue(s.ok, s.failures.joinToString("\n"))
        }
        // AES-GCM for HPKE comes from the highest-priority provider (Conscrypt here, as on Android).
        assertEquals(name, javax.crypto.Cipher.getInstance("AES/GCM/NoPadding").provider.name)
    }
}
