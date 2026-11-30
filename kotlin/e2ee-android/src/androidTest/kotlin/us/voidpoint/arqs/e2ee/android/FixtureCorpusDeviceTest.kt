package us.voidpoint.arqs.e2ee.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import us.voidpoint.arqs.e2ee.android.testkit.FixtureCorpus
import java.io.File
import java.security.KeyStore

/**
 * The shared language-neutral corpus (test-vectors/v1) through the production Android path:
 * Android Keystore protector + SQLite store + engine + tink-android (Conscrypt-preferring paths).
 */
@RunWith(AndroidJUnit4::class)
class FixtureCorpusDeviceTest {
    private val ctx = DeviceSupport.context
    private val dir = File(ctx.noBackupFilesDir, "fixtures-" + System.nanoTime()).also { it.mkdirs() }
    private val protectors = ArrayList<AndroidKeystoreKeyProtector>()
    private val corpus = FixtureCorpus(DeviceSupport::asset, { AndroidSqliteSecurityStore.openStandalone(File(dir, it)) },
        { ns -> AndroidKeystoreKeyProtector.create(DeviceSupport.namespace(ns)).also { protectors += it } })

    @After fun close() {
        corpus.close(); dir.deleteRecursively()
        val ks = KeyStore.getInstance("AndroidKeyStore"); ks.load(null)
        for (p in protectors) for (a in p.aliases()) ks.deleteEntry(a)
    }

    private fun run(r: FixtureCorpus.Report) {
        DeviceSupport.log("CORPUS|$r")
        r.notes.forEach { DeviceSupport.log("CORPUS|note|$it") }
        assertTrue(r.toString(), r.failures.isEmpty() && r.passed > 0)
    }

    @Test fun valid() = run(corpus.runValid())
    @Test fun negativeEnvelopes() = run(corpus.runNegativeEnvelopes())
    @Test fun negativeArtifacts() = run(corpus.runNegativeArtifacts())
    @Test fun negativeText() = run(corpus.runNegativeText())
    @Test fun keyValidation() = run(corpus.runKeyValidation { DeviceSupport.asset("ed25519_test.json") })
}
