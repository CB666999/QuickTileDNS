package com.rbn.qtsettings

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import cc.skysparkle.sparkledns.DnsDiagnosis
import cc.skysparkle.sparkledns.DnsMessage
import cc.skysparkle.sparkledns.QueryLog
import cc.skysparkle.sparkledns.QueryStatus
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class DiagnosisInstrumentedTest {
    @Test fun diagnoseWithoutDomainHistoryAndDoNotIncludePersonalIdentifiers() {
        val app = InstrumentationRegistry.getInstrumentation().targetContext.applicationContext
        val recording = QueryLog.recording
        try {
            DnsDiagnosis.stop(app)
            DnsDiagnosis.clear(app)
            QueryLog.enableRecording(false)
            DnsDiagnosis.start(app, 15)
            assertTrue(DnsDiagnosis.view.value.running)
            QueryLog.record(DnsMessage.Question("private-name.example", 1), QueryStatus.FAILED, 200, 12345,
                resolver = "private-profile", protocol = "DoT")
            QueryLog.record(DnsMessage.Question("another-private.example", 1), QueryStatus.OK, 40, 54321,
                resolver = "profile-two", protocol = "DoH")
            DnsDiagnosis.stop(app)
            val report = requireNotNull(DnsDiagnosis.view.value.report)
            val parsed = JSONObject(report)
            assertEquals("stopped", parsed.getString("state"))
            assertEquals(1L, parsed.getJSONObject("dot").getLong("failed"))
            assertEquals(1L, parsed.getJSONObject("doh").getLong("upstream_ok"))
            assertFalse(report.contains("private-name.example"))
            assertFalse(report.contains("another-private.example"))
            assertFalse(report.contains("private-profile"))
            assertFalse(report.contains("profile-two"))
            assertTrue(QueryLog.snapshot().isEmpty())
            assertTrue(DnsDiagnosis.asText(report).contains("Diagnose"))
            QueryLog.record(DnsMessage.Question("after-stop.example", 1), QueryStatus.OK, 1, -1, protocol = "DoH")
            assertEquals(report, DnsDiagnosis.view.value.report)
        } finally {
            DnsDiagnosis.stop(app)
            DnsDiagnosis.clear(app)
            QueryLog.enableRecording(recording)
        }
    }
}
