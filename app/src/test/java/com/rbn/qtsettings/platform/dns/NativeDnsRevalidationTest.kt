package com.rbn.qtsettings.platform.dns

import org.junit.Assert.assertEquals
import org.junit.Test
import com.rbn.qtsettings.platform.dns.NativeDnsRevalidation.Decision

class NativeDnsRevalidationTest {
    private fun NativeDnsRevalidation.at(
        time: Long, physical: Boolean = true, validated: Boolean = false,
        same: Boolean = true, newSession: Boolean = false
    ) = next(time, same, newSession, physical, validated)

    @Test fun delayedDefaultRouteThenStrictRecovery() {
        val p = NativeDnsRevalidation(0)
        assertEquals(Decision.WAIT, p.at(100, physical = false))
        assertEquals(Decision.WAIT, p.at(750, physical = false))
        assertEquals(Decision.WAIT, p.at(2_000, physical = false, validated = true))
        assertEquals(Decision.REFRESH, p.at(2_500))
        assertEquals(Decision.WAIT, p.at(2_600))
        assertEquals(Decision.READY, p.at(5_000, validated = true))
        assertEquals(1, p.attempts)
    }

    @Test fun failedFirstProbeIsRetriedWithoutUnboundedPolling() {
        val p = NativeDnsRevalidation(0)
        assertEquals(Decision.WAIT, p.at(749))
        assertEquals(Decision.REFRESH, p.at(750))
        assertEquals(Decision.WAIT, p.at(2_749))
        assertEquals(Decision.VERIFY_CONNECTIVITY, p.at(2_750))
        assertEquals(Decision.WAIT, p.at(7_749))
        assertEquals(Decision.VERIFY_CONNECTIVITY, p.at(7_750))
        assertEquals(Decision.WAIT, p.at(22_999))
        assertEquals(Decision.EXPIRED, p.at(23_000))
        assertEquals(3, p.attempts)
    }

    @Test fun userChoiceOrNewVpnCancelsPendingAttempt() {
        val p = NativeDnsRevalidation(0)
        assertEquals(Decision.REFRESH, p.at(750))
        assertEquals(Decision.CANCELLED, p.at(8_000, same = false))
        assertEquals(Decision.CANCELLED, p.at(8_000, newSession = true))
        assertEquals(1, p.attempts)
    }

    @Test fun cachedValidationCannotSkipFreshEvaluation() {
        val p = NativeDnsRevalidation(0)
        assertEquals(Decision.REFRESH, p.at(750, validated = true))
        assertEquals(Decision.WAIT, p.at(1_250, validated = true))
        assertEquals(Decision.READY, p.at(7_750, validated = true))
        assertEquals(1, p.attempts)
    }

    @Test fun genuineValidationTransitionStopsFurtherAttemptsImmediately() {
        val p = NativeDnsRevalidation(0)
        assertEquals(Decision.REFRESH, p.at(750))
        assertEquals(Decision.VERIFY_CONNECTIVITY, p.at(2_750))
        assertEquals(Decision.READY, p.at(3_200, validated = true))
        assertEquals(2, p.attempts)
    }

    @Test fun noPhysicalNetworkNeverRefreshes() {
        val p = NativeDnsRevalidation(0)
        assertEquals(Decision.WAIT, p.at(7_750, physical = false))
        assertEquals(Decision.EXPIRED, p.at(23_000, physical = false))
        assertEquals(0, p.attempts)
    }
}
