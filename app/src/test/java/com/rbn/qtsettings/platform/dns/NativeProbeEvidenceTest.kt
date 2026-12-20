package com.rbn.qtsettings.platform.dns

import com.rbn.qtsettings.platform.dns.NativeProbeEvidence.Decision
import org.junit.Assert.assertEquals
import org.junit.Test

class NativeProbeEvidenceTest {
    @Test fun nativeSuccessCancelsUnnecessaryDiagnostic() {
        val e = NativeProbeEvidence()
        assertEquals(Decision.NATIVE_READY, e.nativeResult(true))
        assertEquals(Decision.WAIT, e.directResult(false))
    }

    @Test fun independentTlsSuccessDoesNotDeclareNativeDnsReady() {
        val e = NativeProbeEvidence()
        assertEquals(Decision.WAIT, e.directResult(true))
        assertEquals(Decision.STRICT_REFRESH, e.nativeResult(false))
    }

    @Test fun nativeTimeoutAloneDoesNotTriggerNetworkChanges() {
        val e = NativeProbeEvidence()
        assertEquals(Decision.WAIT, e.nativeResult(false))
        assertEquals(Decision.STRICT_REFRESH, e.directResult(true))
    }

    @Test fun twoFailuresRemainUnavailableAndNativeSuccessWins() {
        val both = NativeProbeEvidence()
        assertEquals(Decision.WAIT, both.directResult(false))
        assertEquals(Decision.BOTH_FAILED, both.nativeResult(false))
        val native = NativeProbeEvidence()
        assertEquals(Decision.WAIT, native.directResult(false))
        assertEquals(Decision.NATIVE_READY, native.nativeResult(true))
    }
}
