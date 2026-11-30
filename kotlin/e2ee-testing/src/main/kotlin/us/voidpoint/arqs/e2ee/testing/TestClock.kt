package us.voidpoint.arqs.e2ee.testing

import us.voidpoint.arqs.e2ee.E2eeClock
import us.voidpoint.arqs.e2ee.MonotonicTime

/** TEST-ONLY controllable clock. */
public class TestClock @JvmOverloads constructor(@Volatile public var wall: Long = 1_800_000_000_000L) : E2eeClock {
    @Volatile public var monoNanos: Long = 1_000_000_000L
    @Volatile public var domain: String? = "test-boot-1"
    @Volatile public var reliable: Boolean = true

    /** Advances wall and monotonic time together. */
    public fun advance(millis: Long) { wall += millis; monoNanos += millis * 1_000_000 }

    override fun wallMillis(): Long = wall
    override fun monotonic(): MonotonicTime? = domain?.let { MonotonicTime(it, monoNanos) }
    override fun isWallClockReliable(): Boolean = reliable
}
