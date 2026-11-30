package us.voidpoint.arqs.e2ee

import java.util.UUID

/** A monotonic reading valid only within [domain] (e.g. one boot or one process). */
public class MonotonicTime(public val domain: String, public val nanos: Long)

/**
 * Time source for invitation expiry and the clock high-water mark (§6.1). The initiator's clock is
 * the authority for expiry; no time travels on the wire.
 */
public interface E2eeClock {
    /** Current wall-clock time in epoch milliseconds. */
    public fun wallMillis(): Long

    /** Monotonic time with its comparability domain, or null if unavailable. */
    public fun monotonic(): MonotonicTime?

    /** False if the platform knows wall time is currently unreliable. */
    public fun isWallClockReliable(): Boolean = true

    public companion object {
        /**
         * System clock. The monotonic domain is per JVM instance (System.nanoTime is only comparable
         * within one process); an Android adapter should use elapsedRealtime with a boot identifier.
         */
        @JvmStatic
        public fun system(): E2eeClock = SystemClockImpl
    }
}

private object SystemClockImpl : E2eeClock {
    private val domain = "jvm:" + UUID.randomUUID()
    override fun wallMillis(): Long = System.currentTimeMillis()
    override fun monotonic(): MonotonicTime = MonotonicTime(domain, System.nanoTime())
}
