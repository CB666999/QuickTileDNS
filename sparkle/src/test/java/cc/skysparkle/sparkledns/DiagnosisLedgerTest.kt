package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test

class DiagnosisLedgerTest {
    @Test fun bootstrapRecoveryDoesNotEraseAttemptFailuresOrCountAsClientQuery() {
        val stats = DiagnosisLedger(0, 10_000, 0)
        stats.detail(100, "DoT", "bootstrap-transport", "TCP_CONNECT:TIMEOUT", 1300)
        stats.detail(101, "DoT", "bootstrap-transport-error", "TCP_CONNECT:DEADLINE_CANCELLED:FIRST:QUAD9_1", 1300)
        stats.detail(300, "DoT", "bootstrap-recovery", "RECOVERED", 1500)
        stats.detail(301, "DoT", "transport", "RESPONSE:IO", 0)
        stats.detail(302, "DoT", "transport-recovery", "RECOVERED", 300)
        val snapshot = stats.snapshot(500)
        assertEquals(1L, snapshot.dot.bootstrapAttemptsFailed)
        assertEquals(1L, snapshot.dot.bootstrapRecoveries)
        assertEquals(1L, snapshot.dot.transportAttemptsFailed)
        assertEquals(1L, snapshot.dot.transportRecoveries)
        assertEquals(0L, snapshot.dot.failed)
        assertEquals(0L, snapshot.dot.total)
    }

    @Test fun leakTestServfailIsSeparateButRemainsAnActualFailure() {
        val stats = DiagnosisLedger(0, 10_000, 0)
        stats.query(1, "DoT", QueryStatus.FAILED, 10, "UPSTREAM", "UNSPECIFIED",
            EdeReport(EdeStatus.NO_OPT), leakTest = true)
        stats.query(2, "DoT", QueryStatus.FAILED, 20, "RESOLVER", leakTest = true)
        val counts = stats.snapshot(3).dot
        assertEquals(1L, counts.leakTestServfail)
        assertEquals(1L, counts.otherServfail)
        assertEquals(1L, counts.resolverFailed)
        assertEquals(2L, counts.otherFailed)
        assertEquals(2L, counts.failed)
    }

    @Test fun countsByTransportAndKeepsLocalBlocksSeparateFromErrors() {
        val stats = DiagnosisLedger(100, 1000, 0)
        stats.query(110, "DoT", QueryStatus.OK, 40)
        stats.query(120, "DoT", QueryStatus.FAILED, 80)
        stats.query(130, "DoT", QueryStatus.BLOCKED, 0)
        stats.query(140, "DoH", QueryStatus.CACHED, 0)
        stats.query(150, "not-a-protocol", QueryStatus.OK, 5)
        val s = stats.snapshot(200)
        assertEquals(3L, s.dot.total)
        assertEquals(1L, s.dot.failed)
        assertEquals(1L, s.dot.blocked)
        assertEquals(60L, s.dot.average)
        assertEquals(80, s.dot.latencyMax)
        assertEquals(1L, s.doh.cached)
    }

    @Test fun durationAndStopRejectLateSamplesAndQueries() {
        val stats = DiagnosisLedger(100, 1000, 0)
        stats.query(99, "DoH", QueryStatus.OK, 5)
        stats.query(1100, "DoH", QueryStatus.OK, 5)
        stats.query(1099, "DoH", QueryStatus.OK, 5)
        val end = stats.finish(1200, "completed")
        stats.query(500, "DoH", QueryStatus.OK, 5)
        assertEquals(1L, end.doh.total)
        assertEquals(1000L, end.elapsed)
        assertEquals(end, stats.snapshot(1200))
    }

    @Test fun failureSpansAndProbesAreIndependentFromActualQueries() {
        val stats = DiagnosisLedger(0, 10_000, 0)
        stats.health(10, "DoT", "TLS_FAILURE")
        stats.health(100, "DoT", "UPSTREAM")
        stats.probe(110, "DoT", "OK", 15)
        assertTrue(stats.snapshot(120).failureOpen)
        stats.health(1000, "DoT", null)
        stats.probe(1200, "DoH", "DEADLINE", 80)
        stats.probe(1300, "VPN", "SKIPPED", 0)
        val result = stats.snapshot(1400)
        assertFalse(result.failureOpen)
        assertEquals(990L, result.longestFailure)
        assertEquals(1L, result.probeOk)
        assertEquals(1L, result.probeFailed)
        assertEquals(1L, result.probeSkipped)
        assertEquals(0L, result.dot.total)
    }

    @Test fun samplesDetectSuspensionAndBoundEventMemory() {
        val stats = DiagnosisLedger(0, 100_000, 0)
        stats.sample(5, "wifi", 80)
        stats.sample(2005, "wifi", 79)
        stats.sample(9005, "mobile", 78)
        repeat(4200) { stats.event(10_000L + it, "vpn", "link-changed") }
        val s = stats.snapshot(20_000)
        assertEquals(3L, s.samples)
        assertEquals(7000L, s.maxSampleGap)
        assertEquals(80, s.firstBattery ?: -1)
        assertEquals(78, s.lastBattery ?: -1)
        assertEquals(4096, s.events.size)
        assertEquals(106L, s.dropped)
    }
}
