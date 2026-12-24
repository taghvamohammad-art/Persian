package kittoku.osc.brand

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class UsageLevelTest {
    private val gb = 1024L * 1024 * 1024
    private val start = "2026-12-01 10:00:00"
    private val end = "2026-12-31 10:00:00"   // 30 days

    @Test
    fun smallerOfVolumeAndTime() {
        // 25 of 30 days left, 500 MB of 30 GB left: the volume decides (red)
        val f = UsageLevel.leftFraction(30 * gb, 500L * 1024 * 1024, start, end, 25 * 86400L)!!
        assertEquals(500.0 / (30 * 1024), f, 1e-9)
        assertEquals(UsageLevel.Level.CRITICAL, UsageLevel.level(f))
        // plenty of volume, 3 of 30 days left: the time decides
        assertEquals(0.1, UsageLevel.leftFraction(30 * gb, 29 * gb, start, end, 3 * 86400L)!!, 1e-9)
    }

    @Test
    fun onlyOneOfThem() {
        assertEquals(0.5, UsageLevel.leftFraction(10 * gb, 5 * gb, null, null, null)!!, 1e-9)
        assertEquals(0.5, UsageLevel.leftFraction(null, null, start, end, 15 * 86400L)!!, 1e-9)
        assertNull(UsageLevel.leftFraction(null, null, null, null, null))
        assertNull(UsageLevel.leftFraction(0, 0, "bad", end, 10))
    }

    @Test
    fun colours() {
        assertEquals(UsageLevel.Level.OK, UsageLevel.level(1.0))
        assertEquals(UsageLevel.Level.OK, UsageLevel.level(0.51))
        assertEquals(UsageLevel.Level.HALF, UsageLevel.level(0.5))
        assertEquals(UsageLevel.Level.HALF, UsageLevel.level(0.21))
        assertEquals(UsageLevel.Level.LOW, UsageLevel.level(0.2))
        assertEquals(UsageLevel.Level.LOW, UsageLevel.level(0.11))
        assertEquals(UsageLevel.Level.CRITICAL, UsageLevel.level(0.1))
        assertEquals(UsageLevel.Level.CRITICAL, UsageLevel.level(0.0))
    }
}
