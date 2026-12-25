package com.rbn.qtsettings.platform.automation

import org.junit.Assert.*
import org.junit.Test

class VpnReleaseGateTest {
    @Test fun missingNetworkCannotConfirmRelease() {
        val gate = VpnReleaseGate<String>()
        assertFalse(gate.observe(null, 0))
        assertFalse(gate.observe(null, 1000))
        assertFalse(gate.observe("wifi", 1100))
        assertFalse(gate.observe("wifi", 1599))
        assertTrue(gate.observe("wifi", 1600))
    }

    @Test fun newPhysicalDefaultMustSettleAgain() {
        val gate = VpnReleaseGate<String>()
        assertFalse(gate.observe("wifi", 0))
        assertFalse(gate.observe("mobile", 450))
        assertFalse(gate.observe("mobile", 949))
        assertTrue(gate.observe("mobile", 950))
        assertFalse(gate.observe(null, 1000))
        assertFalse(gate.observe("mobile", 1500))
        assertTrue(gate.observe("mobile", 2000))
    }
}
