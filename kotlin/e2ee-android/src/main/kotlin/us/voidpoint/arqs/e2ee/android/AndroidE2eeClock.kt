package us.voidpoint.arqs.e2ee.android

import android.content.Context
import android.os.SystemClock
import android.provider.Settings
import us.voidpoint.arqs.e2ee.E2eeClock
import us.voidpoint.arqs.e2ee.MonotonicTime
import java.io.File

/**
 * Android [E2eeClock] for invitation expiry and the clock high-water mark (PROTOCOL_V1.md §6.1).
 *
 * - Wall time: `System.currentTimeMillis()`.
 * - Monotonic time: `SystemClock.elapsedRealtimeNanos()` (includes deep sleep, resets at boot) in
 *   the domain `boot:<Settings.Global.BOOT_COUNT>`; if the boot count is unreadable, the kernel
 *   `boot_id`; otherwise no monotonic evidence (null) — values are never compared across boots.
 * - [isWallClockReliable] is always true: Android exposes no "known unreliable" signal. Rollback is
 *   still detected by the persisted high-water mark. Applications that observe
 *   `ACTION_TIME_CHANGED` may additionally provide their own [E2eeClock].
 */
public class AndroidE2eeClock internal constructor(private val domain: String?) : E2eeClock {
    override fun wallMillis(): Long = System.currentTimeMillis()

    override fun monotonic(): MonotonicTime? = domain?.let { MonotonicTime(it, SystemClock.elapsedRealtimeNanos()) }

    /** The monotonic comparability domain of this boot, or null if unavailable. */
    public fun monotonicDomain(): String? = domain

    override fun toString(): String = "AndroidE2eeClock($domain)"

    public companion object {
        /** Determines the boot domain once; reuse the instance for the process lifetime. */
        @JvmStatic
        public fun create(context: Context): AndroidE2eeClock = AndroidE2eeClock(bootDomain(context.applicationContext))

        internal fun bootDomain(context: Context): String? {
            val count = try {
                Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, -1)
            } catch (_: Exception) { -1 }
            if (count >= 0) return "boot:$count"
            val id = try { File("/proc/sys/kernel/random/boot_id").readText().trim() } catch (_: Exception) { "" }
            return if (BOOT_ID.matches(id)) "boot-id:$id" else null
        }

        private val BOOT_ID = Regex("[0-9a-f-]{16,64}")
    }
}
