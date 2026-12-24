package cc.skysparkle.sparkledns

import org.junit.Assert.assertEquals
import org.junit.Test

class StopReasonTest {
    @Test fun knownReasonsAreKept() {
        for (reason in listOf("NOTIFICATION", "FILTER_SWITCH", "DNS_SWITCH", "PROVIDER_SWITCH",
            "NATIVE_DNS_SELECTED", "RECOVERY_HELPER_LOST", "APP")) assertEquals(reason, stopReasonLabel(reason))
    }

    @Test fun missingOrForeignReasonsStayBounded() {
        assertEquals("UNKNOWN", stopReasonLabel(null))
        assertEquals("UNKNOWN", stopReasonLabel(""))
        assertEquals("UNKNOWN", stopReasonLabel("evil\nline"))
        assertEquals("UNKNOWN", stopReasonLabel("lowercase"))
        assertEquals("UNKNOWN", stopReasonLabel("A".repeat(25)))
    }
}

class VpnAppExclusionTest {
    @org.junit.Test fun onlySurfsharkIsExcluded() {
        org.junit.Assert.assertEquals(setOf("com.surfshark.vpnclient.android"), VPN_APP_EXCLUSIONS)
    }
}
