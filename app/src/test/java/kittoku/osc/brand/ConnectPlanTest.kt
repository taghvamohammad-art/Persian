package kittoku.osc.brand

import org.junit.Assert.assertEquals
import org.junit.Test

class ConnectPlanTest {
    private val own = "g6a306d285ca949c3"

    @Test
    fun withoutLinuxServers() {
        assertEquals(Start.SSTP, ConnectPlan.start(0, null, sstpFirst = false))
        assertEquals(Start.SSTP, ConnectPlan.start(0, null, sstpFirst = true))
        // a reseller's own server not in the config yet: never SSTP
        assertEquals(Start.NONE, ConnectPlan.start(0, own, sstpFirst = false))
    }

    @Test
    fun linuxFirstUnlessOnlySstpWorkedHere() {
        assertEquals(Start.LINUX, ConnectPlan.start(2, null, sstpFirst = false))
        assertEquals(Start.SSTP_THEN_LINUX, ConnectPlan.start(2, null, sstpFirst = true))
        // just leaving SSTP because Linux works again: Linux, not SSTP again
        assertEquals(Start.LINUX, ConnectPlan.start(2, null, sstpFirst = true, leftSstp = true))
        // dedicated users never get SSTP, whatever the network
        assertEquals(Start.LINUX, ConnectPlan.start(1, own, sstpFirst = true))
    }

    @Test
    fun afterLinuxFailed() {
        assertEquals(Start.SSTP_THEN_LINUX, ConnectPlan.afterLinuxFailed(null))
        assertEquals(Start.NONE, ConnectPlan.afterLinuxFailed(own))
    }
}
