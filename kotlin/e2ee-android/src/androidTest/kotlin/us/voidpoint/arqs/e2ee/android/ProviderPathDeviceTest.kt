package us.voidpoint.arqs.e2ee.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.google.crypto.tink.internal.ConscryptUtil
import com.google.crypto.tink.signature.Ed25519Parameters
import com.google.crypto.tink.signature.Ed25519PublicKey
import com.google.crypto.tink.subtle.Ed25519Verify
import com.google.crypto.tink.util.Bytes
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import us.voidpoint.arqs.e2ee.android.testkit.bin
import us.voidpoint.arqs.e2ee.android.testkit.o
import us.voidpoint.arqs.e2ee.android.testkit.obj
import us.voidpoint.arqs.e2ee.android.testkit.parseJson
import us.voidpoint.arqs.e2ee.android.testkit.str
import us.voidpoint.arqs.e2ee.android.testkit.toHex
import us.voidpoint.arqs.e2ee.codec.WireCodec
import java.security.Security

/**
 * OBSERVATIONAL (informative) record of which provider paths tink-android takes on this device and
 * how the raw providers behave on the §5.1 corpus WITHOUT the library's prechecks. The library's
 * own acceptance is asserted in FixtureCorpusDeviceTest; here we only assert the library result is
 * independent of what the raw provider does.
 */
@RunWith(AndroidJUnit4::class)
class ProviderPathDeviceTest {
    private val kv by lazy { parseJson(DeviceSupport.asset("key-validation.json")) }
    private val valid by lazy { parseJson(DeviceSupport.asset("valid.json")) }

    @Test fun recordProviderPaths() {
        DeviceSupport.log("PROVIDERS|" + Security.getProviders().joinToString(",") { it.name + ":" + it.version })
        val conscrypt = ConscryptUtil.providerOrNull()
        DeviceSupport.log("PROVIDERS|tink ConscryptUtil.providerOrNull=" + (conscrypt?.let { it.name + ":" + it.version + ":" + it.javaClass.name } ?: "null"))
        val xdh = conscrypt?.let { runCatching { javax.crypto.KeyAgreement.getInstance("XDH", it).provider.name }.getOrElse { e -> "unavailable(${e.javaClass.simpleName})" } }
        DeviceSupport.log("PROVIDERS|Conscrypt XDH KeyAgreement=$xdh")
        val tinkX = runCatching { com.google.crypto.tink.hybrid.internal.X25519Conscrypt.create(); "X25519Conscrypt (HPKE KEM uses Conscrypt)" }
            .getOrElse { "X25519Java fallback (${it.message})" }
        DeviceSupport.log("PROVIDERS|tink HPKE X25519 path=$tinkX")
        val edImpl = runCatching {
            val pk = Ed25519PublicKey.create(Ed25519Parameters.Variant.NO_PREFIX, Bytes.copyFrom(ByteArray(32).also { it[0] = 9 }), null)
            val v = Ed25519Verify.create(pk)
            val f = v.javaClass.getDeclaredField("impl").also { it.isAccessible = true }
            v.javaClass.simpleName + "/" + (f.get(v)?.javaClass?.simpleName ?: "?")
        }.getOrElse { "create failed: ${it.javaClass.simpleName}" }
        DeviceSupport.log("PROVIDERS|tink Ed25519Verify.create impl=$edImpl (library pins new Ed25519Verify(pk) = pure Java)")
    }

    @Test fun rawX25519ProviderBehaviourWithoutPrechecks() {
        val bPriv = valid.obj("identities").obj("B").bin("x25519_private")
        val conscrypt = runCatching { com.google.crypto.tink.hybrid.internal.X25519Conscrypt.create() }.getOrNull()
        var mismatchesVsPolicy = 0; var n = 0
        for (ee in kv["x25519_public"].asJsonArray) {
            val e = ee.o(); val u = e.bin("public"); if (u.size != 32) continue
            n++
            val expected = e.str("expected") == "accept"
            val pure = runCatching { com.google.crypto.tink.subtle.X25519.computeSharedSecret(bPriv, u) }
            val cons = conscrypt?.let { c -> runCatching { c.computeSharedSecret(bPriv, u) } }
            fun d(r: Result<ByteArray>?) = when { r == null -> "n/a"; r.isFailure -> "error"; r.getOrThrow().all { it.toInt() == 0 } -> "zero"; else -> "ok:" + r.getOrThrow().toHex().take(8) }
            val providerAccepts = (cons ?: pure).isSuccess && !(cons ?: pure).getOrThrow().all { it.toInt() == 0 }
            if (providerAccepts != expected) mismatchesVsPolicy++
            DeviceSupport.log("RAWX25519|${e.str("id")}|policy=${e.str("expected")}|tinkPureJava=${d(pure)}|conscrypt=${d(cons)}|library=${WireCodec.isAcceptableX25519(u)}")
            assertTrue(WireCodec.isAcceptableX25519(u) == expected)
        }
        DeviceSupport.log("RAWX25519|summary n=$n rawProviderMismatchesVsPolicy=$mismatchesVsPolicy conscryptAvailable=${conscrypt != null}")
    }

    @Test fun rawEd25519ProviderBehaviourWithoutPrechecks() {
        var n = 0; var rawMismatch = 0
        val cases = kv["ed25519_signature"].asJsonArray.map { it.o() }.map { Triple(it.str("id"), it, it.str("expected") == "accept") } +
            kv.obj("cross_reference")["ed25519_speccheck"].asJsonArray.map { it.o() }.map { Triple("speccheck-" + it["case"].asInt, it, it.str("v1_expected") == "accept") }
        for ((id, e, expected) in cases) {
            n++
            val raw = runCatching {
                val pk = Ed25519PublicKey.create(Ed25519Parameters.Variant.NO_PREFIX, Bytes.copyFrom(e.bin("public")), null)
                Ed25519Verify.create(pk).verify(e.bin("signature"), e.bin("message")); true
            }.getOrElse { false }
            if (raw != expected) { rawMismatch++; DeviceSupport.log("RAWED25519|mismatch|$id|policy=$expected|tinkCreate=$raw") }
            assertTrue(id, WireCodec.verifyEd25519(e.bin("public"), e.bin("message"), e.bin("signature")) == expected)
        }
        DeviceSupport.log("RAWED25519|summary n=$n tinkCreatePathMismatchesVsPolicy=$rawMismatch (library: 0)")
    }
}
