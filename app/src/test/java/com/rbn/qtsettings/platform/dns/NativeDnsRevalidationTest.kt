package com.rbn.qtsettings.platform.dns

import org.junit.Assert.assertEquals
import org.junit.Test
import com.rbn.qtsettings.platform.dns.NativeDnsRevalidation.Decision

class NativeDnsRevalidationTest {
    private fun NativeDnsRevalidation.at(
        time: Long, physical: Boolean = true, validated: Boolean = false,
        nativeAnswered: Boolean = false, inFlight: Boolean = false,
        same: Boolean = true, newSession: Boolean = false, strict: Boolean = true
    ) = next(time, same, newSession, physical, strict, validated, nativeAnswered, inFlight)

    @Test fun probeStartsOnActualPhysicalRouteWithoutFixedSettleDelay() {
        val p = NativeDnsRevalidation(0)
        assertEquals(Decision.WAIT, p.at(0, physical = false))
        assertEquals(Decision.PROBE, p.at(101, physical = true))
        assertEquals(Decision.WAIT, p.at(102, inFlight = true))
        assertEquals(Decision.READY, p.at(180, validated = true, nativeAnswered = true))
    }

    @Test fun delayedDefaultRouteThenStrictRecovery() {
        val p = NativeDnsRevalidation(0)
        assertEquals(Decision.WAIT, p.at(100, physical = false))
        assertEquals(Decision.WAIT, p.at(750, physical = false))
        assertEquals(Decision.WAIT, p.at(2_000, physical = false, validated = true))
        assertEquals(Decision.PROBE, p.at(2_500))
        assertEquals(Decision.WAIT, p.at(2_600))
        assertEquals(Decision.READY, p.at(5_000, validated = true, nativeAnswered = true))
        assertEquals(1, p.attempts)
    }

    @Test fun failedProbeIsRetriedWithoutUnboundedPolling() {
        val p = NativeDnsRevalidation(0)
        assertEquals(Decision.WAIT, p.at(749, physical = false))
        assertEquals(Decision.PROBE, p.at(750))
        assertEquals(Decision.WAIT, p.at(6_749))
        assertEquals(Decision.PROBE, p.at(6_750))
        assertEquals(Decision.WAIT, p.at(12_749))
        assertEquals(Decision.PROBE, p.at(12_750))
        assertEquals(Decision.WAIT, p.at(22_999))
        assertEquals(Decision.EXPIRED, p.at(23_000))
        assertEquals(3, p.attempts)
    }

    @Test fun userChoiceOrNewVpnCancelsPendingAttempt() {
        val p = NativeDnsRevalidation(0)
        assertEquals(Decision.PROBE, p.at(750))
        assertEquals(Decision.CANCELLED, p.at(8_000, same = false, inFlight = true))
        assertEquals(Decision.CANCELLED, p.at(8_000, newSession = true, inFlight = true))
        assertEquals(1, p.attempts)
    }

    @Test fun cachedValidationCannotBeMistakenForNativeRecovery() {
        val p = NativeDnsRevalidation(0)
        assertEquals(Decision.PROBE, p.at(750, validated = true))
        assertEquals(Decision.WAIT, p.at(1_250, validated = true))
        assertEquals(Decision.PROBE, p.at(6_750, validated = true))
        assertEquals(Decision.READY, p.at(7_750, validated = true, nativeAnswered = true))
        assertEquals(2, p.attempts)
    }

    @Test fun networkValidationAfterDirectTlsProofStillRequiresNativeAnswer() {
        val p = NativeDnsRevalidation(0)
        assertEquals(Decision.PROBE, p.at(750))
        assertEquals(Decision.WAIT, p.at(3_200, validated = true))
        assertEquals(Decision.PROBE, p.at(6_750, validated = true))
        assertEquals(Decision.READY, p.at(7_000, validated = true, nativeAnswered = true))
        assertEquals(2, p.attempts)
    }

    @Test fun nativeAnswerWithoutValidatedNetworkDoesNotEndRecovery() {
        val p = NativeDnsRevalidation(0)
        assertEquals(Decision.PROBE, p.at(750))
        assertEquals(Decision.WAIT, p.at(1_250, nativeAnswered = true))
        assertEquals(Decision.READY, p.at(3_000, nativeAnswered = true, validated = true))
    }

    @Test fun attemptsCannotOverlapAndDeadlineStillApplies() {
        val p = NativeDnsRevalidation(0)
        assertEquals(Decision.PROBE, p.at(750))
        assertEquals(Decision.WAIT, p.at(6_750, inFlight = true))
        assertEquals(Decision.PROBE, p.at(7_250))
        assertEquals(Decision.EXPIRED, p.at(23_000, inFlight = true))
        assertEquals(2, p.attempts)
    }

    @Test fun pendingStrictActivationNeverCountsAsFailedProbe() {
        val p = NativeDnsRevalidation(0)
        assertEquals(Decision.WAIT, p.at(9, strict = false, validated = true))
        assertEquals(Decision.WAIT, p.at(105, strict = false, validated = true))
        assertEquals(0, p.attempts)
        assertEquals(Decision.PROBE, p.at(108, strict = true, validated = true))
        assertEquals(Decision.READY, p.at(230, strict = true, validated = true, nativeAnswered = true))
    }

    @Test fun strictRefreshRequiresRepeatedConfirmedFailuresOnSameNetwork() {
        val p = NativeDnsRevalidation(0)
        org.junit.Assert.assertFalse(p.allowStrictRefresh())
        p.observeStrictNetwork(101)
        org.junit.Assert.assertFalse(p.allowStrictRefresh())
        p.observeStrictNetwork(null)
        p.observeStrictNetwork(101)
        org.junit.Assert.assertFalse(p.allowStrictRefresh())
        p.resetFailureEvidence()
        org.junit.Assert.assertFalse(p.allowStrictRefresh())
        p.observeStrictNetwork(102)
        org.junit.Assert.assertFalse(p.allowStrictRefresh())
        org.junit.Assert.assertTrue(p.allowStrictRefresh())
        org.junit.Assert.assertFalse(p.allowStrictRefresh())
        p.observeStrictNetwork(103)
        org.junit.Assert.assertFalse(p.allowStrictRefresh())
    }

    @Test fun replacementGetsOneFreshProbeEvenAfterOriginalBudgetIsExhausted() {
        val p = NativeDnsRevalidation(0)
        org.junit.Assert.assertFalse(p.observePhysicalNetwork(100))
        p.observeStrictNetwork(100)
        assertEquals(Decision.PROBE, p.at(100))
        assertEquals(Decision.PROBE, p.at(6_100))
        assertEquals(Decision.PROBE, p.at(12_100))
        assertEquals(Decision.WAIT, p.at(18_100))
        org.junit.Assert.assertTrue(p.observePhysicalNetwork(104))
        p.observeStrictNetwork(null)
        assertEquals(Decision.WAIT, p.at(19_000, strict = false))
        p.observeStrictNetwork(104)
        assertEquals(Decision.WAIT, p.at(19_050, inFlight = true))
        assertEquals(Decision.PROBE, p.at(19_100))
        org.junit.Assert.assertTrue(p.observePhysicalNetwork(105))
        assertEquals(Decision.WAIT, p.at(20_000))
        assertEquals(Decision.EXPIRED, p.at(23_000))
        assertEquals(4, p.attempts)
    }

    @Test fun missingCapabilitiesAndSameHandleDoNotResetRetryBudget() {
        val p = NativeDnsRevalidation(0)
        org.junit.Assert.assertFalse(p.observePhysicalNetwork(100))
        assertEquals(Decision.PROBE, p.at(100))
        org.junit.Assert.assertFalse(p.observePhysicalNetwork(null))
        org.junit.Assert.assertFalse(p.observePhysicalNetwork(100))
        assertEquals(Decision.WAIT, p.at(200))
        assertEquals(Decision.PROBE, p.at(6_100))
        assertEquals(Decision.PROBE, p.at(12_100))
        assertEquals(Decision.WAIT, p.at(22_999))
        assertEquals(3, p.attempts)
    }

    @Test fun noPhysicalNetworkNeverProbes() {
        val p = NativeDnsRevalidation(0)
        assertEquals(Decision.WAIT, p.at(7_750, physical = false))
        assertEquals(Decision.EXPIRED, p.at(23_000, physical = false))
        assertEquals(0, p.attempts)
    }
}
