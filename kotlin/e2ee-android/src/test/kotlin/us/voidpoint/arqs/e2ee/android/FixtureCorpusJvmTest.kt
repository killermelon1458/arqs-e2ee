package us.voidpoint.arqs.e2ee.android

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import us.voidpoint.arqs.e2ee.android.testkit.FixtureCorpus
import us.voidpoint.arqs.e2ee.android.testkit.SoftwareKeySource
import java.io.File

/**
 * JVM baseline of the shared corpus through the adapter's store/protector code (software key
 * source, Tink pure-Java paths). The instrumented FixtureCorpusDeviceTest runs the same corpus on
 * Android (Keystore, tink-android, Conscrypt-preferring Tink paths).
 */
@RunWith(RobolectricTestRunner::class)
class FixtureCorpusJvmTest {
    private val ctx: Context = ApplicationProvider.getApplicationContext()
    private val src = SoftwareKeySource()
    private val dir = File(ctx.noBackupFilesDir, "fixtures").also { it.mkdirs() }
    private val corpus = FixtureCorpus(FixtureCorpus.repoReader(), { AndroidSqliteSecurityStore.openStandalone(File(dir, it)) },
        { ns -> AndroidKeystoreKeyProtector(ns, KeystorePolicy.defaults(), src) })

    @After fun close() { corpus.close(); dir.deleteRecursively() }

    private fun run(r: FixtureCorpus.Report) {
        println("CORPUS|jvm|$r"); r.notes.forEach { println("CORPUS|jvm|note|$it") }
        assertTrue(r.toString(), r.failures.isEmpty() && r.passed > 0)
    }

    @Test fun valid() = run(corpus.runValid())
    @Test fun negativeEnvelopes() = run(corpus.runNegativeEnvelopes())
    @Test fun negativeArtifacts() = run(corpus.runNegativeArtifacts())
    @Test fun negativeText() = run(corpus.runNegativeText())
    @Test fun keyValidation() = run(corpus.runKeyValidation { File("../../test-vectors/external/wycheproof/ed25519_test.json").readText() })
}
