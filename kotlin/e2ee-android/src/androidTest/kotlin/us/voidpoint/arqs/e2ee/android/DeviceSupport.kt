package us.voidpoint.arqs.e2ee.android

import android.content.Context
import android.os.Build
import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry
import java.security.KeyStore

/** TEST-ONLY device helpers. Result lines are tagged "ARQSTEST" in logcat. */
object DeviceSupport {
    val context: Context get() = InstrumentationRegistry.getInstrumentation().targetContext

    fun log(line: String) {
        val msg = "API${Build.VERSION.SDK_INT}|$line"
        Log.i("ARQSTEST", msg)
        println("ARQSTEST|$msg")
    }

    fun asset(name: String): String =
        InstrumentationRegistry.getInstrumentation().context.assets.open(name).use { it.readBytes().toString(Charsets.UTF_8) }

    fun deleteKeystoreEntry(alias: String) {
        val ks = KeyStore.getInstance("AndroidKeyStore"); ks.load(null)
        ks.deleteEntry(alias)
    }

    /** Runs a shell command as the shell user (UiAutomation) and returns its stdout. */
    fun shell(cmd: String): String {
        val pfd = InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand(cmd)
        return android.os.ParcelFileDescriptor.AutoCloseInputStream(pfd).use { it.readBytes().toString(Charsets.UTF_8) }
    }

    fun namespace(prefix: String): String = (prefix + System.nanoTime().toString(36)).take(32)

    fun deviceSummary(): String =
        "sdk=${Build.VERSION.SDK_INT} release=${Build.VERSION.RELEASE} model=${Build.MODEL} product=${Build.PRODUCT} " +
            "fingerprint=${Build.FINGERPRINT} abi=${Build.SUPPORTED_ABIS.joinToString(",")}"
}
