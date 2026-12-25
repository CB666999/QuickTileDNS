package cc.skysparkle.sparkledns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DiagnosisEventClassTest {
    private fun c(kind: String, detail: String) = diagnosisEventClass(kind, detail)

    @Test fun testPagesStayInTheBackground() {
        assertEquals(DiagnosisEventClass.TEST, c("failed-dns-question", "DoT:LEAK_TEST:A:RCODE2"))
        assertEquals(DiagnosisEventClass.TEST, c("failed-dns-question", "DoT:DNSCHECK_TEST:HTTPS:RCODE2"))
        assertEquals(DiagnosisEventClass.TEST, c("edns-request", "DoT:DIAGNOSTIC_OPT_ADDED"))
    }

    @Test fun ordinaryFailuresAndTunnelChangesAreRealErrors() {
        assertEquals(DiagnosisEventClass.REAL, c("failed-dns-question", "DoT:OTHER:A:RCODE2"))
        assertEquals(DiagnosisEventClass.ROUTINE, c("vpn", "stop-requested:NATIVE_DNS_SELECTED:"))
        assertEquals(DiagnosisEventClass.REAL, c("vpn", "revoked:"))
        assertEquals(DiagnosisEventClass.REAL, c("ipv4-tcp", "DoT:DOWNLOAD_IO"))
    }

    @Test fun bridgedProblemsAreNotErrors() {
        assertEquals(DiagnosisEventClass.BRIDGED, c("stale-answer", "DoT:RESOLVER"))
        assertEquals(DiagnosisEventClass.BRIDGED, c("doh-fallback", "DoT:OK"))
        assertEquals(DiagnosisEventClass.BRIDGED, c("transport-recovery", "DoT:RECOVERED"))
        assertEquals(DiagnosisEventClass.ROUTINE, c("doh-fallback", "DoT:FAILED:HTTP_403"))
        assertEquals(DiagnosisEventClass.ROUTINE, c("transport-error", "DoT:RESPONSE:EOF:FRESH_RETRY"))
        assertEquals(DiagnosisEventClass.ROUTINE, c("vpn", "lockdown-on:"))
    }

    @Test fun intendedStopsAreRoutine() {
        assertEquals(DiagnosisEventClass.ROUTINE, c("vpn", "stop-requested:NATIVE_DNS_SELECTED"))
        assertEquals(DiagnosisEventClass.ROUTINE, c("vpn", "stop-requested:PROVIDER_SWITCH"))
        assertEquals(DiagnosisEventClass.REAL, c("vpn", "stop-requested:RECOVERY_HELPER_LOST"))
        assertEquals(DiagnosisEventClass.REAL, c("vpn", "stop-requested:UNKNOWN"))
        assertEquals(DiagnosisEventClass.REAL, c("vpn", "revoked"))
    }

    @Test fun pausedAppConnectionsAreRoutineCleanup() {
        assertEquals(DiagnosisEventClass.ROUTINE, c("ipv4-tcp", "DoT:FLOW_IDLE"))
        assertEquals(DiagnosisEventClass.ROUTINE, c("ipv4-tcp", "DoT:DOWNLOAD_ZERO_WINDOW"))
        assertEquals(DiagnosisEventClass.REAL, c("ipv4-tcp", "DoT:DOWNLOAD_ACK_TIMEOUT"))
        assertEquals(DiagnosisEventClass.REAL, c("ipv4-tcp", "DoT:UPLOAD_IO"))
    }

    @Test fun labelsNameTheStopReason() {
        val label = diagnosisLabel(DiagnosisLine(1, "vpn", "stop-requested:NATIVE_DNS_SELECTED:", null))
        assertTrue(label, label.endsWith("NATIVE_DNS_SELECTED"))
    }
}
