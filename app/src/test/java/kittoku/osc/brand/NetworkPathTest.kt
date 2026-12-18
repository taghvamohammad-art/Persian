package kittoku.osc.brand

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkPathTest {
    @Test
    fun keyOfMobileDataIsTheOperator() {
        assertEquals("cell:43211", NetworkPath.key(true, "43211", listOf("10.1.2.3" to 32)))
        assertNull(NetworkPath.key(true, "", emptyList()))
    }

    @Test
    fun keyOfWifiIsItsNetworkNotTheAddress() {
        val a = NetworkPath.key(false, null, listOf("192.168.1.23" to 24, "169.254.1.1" to 16))
        val b = NetworkPath.key(false, null, listOf("192.168.1.77" to 24))
        assertEquals("net:192.168.1.0/24", a)
        assertEquals(a, b)
        assertEquals("net:10.20.0.0/16", NetworkPath.key(false, null, listOf("10.20.30.40" to 16)))
        assertEquals("net:100.64.3.0/24", NetworkPath.key(false, null, listOf("100.64.3.9" to 30)))
        assertNull(NetworkPath.key(false, null, emptyList()))
    }

    @Test
    fun sstpFirstOnlyWhileRemembered() {
        val now = 1_800_000_000_000L
        assertFalse(NetworkPath.sstpFirst(0L, now))
        assertTrue(NetworkPath.sstpFirst(now - 60_000L, now))
        assertFalse(NetworkPath.sstpFirst(now - NetworkPath.TTL_MS, now))
        assertFalse(NetworkPath.sstpFirst(now + 3_600_000L, now))   // a clock set back
    }
}
