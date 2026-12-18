package com.rbn.qtsettings

import android.content.Context
import cc.skysparkle.sparkledns.DnsMessage
import cc.skysparkle.sparkledns.Prefs
import cc.skysparkle.sparkledns.QueryLog
import cc.skysparkle.sparkledns.QueryStatus
import org.junit.After
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class QueryRecordingTest {
    private val app get() = RuntimeEnvironment.getApplication()
    private val store get() = app.getSharedPreferences("doh", Context.MODE_PRIVATE)

    @After fun resetLog() {
        QueryLog.enableRecording(false)
    }

    private fun record(index: Int) {
        QueryLog.record(DnsMessage.Question("host$index.example", 1), QueryStatus.OK, 5, -1)
    }

    @Test fun applicationStartsRecordingWithoutOpeningHistoryOrChangingVpnSettings() {
        assertTrue(app is QuickTileSettingsApplication)
        assertFalse(store.contains("query_recording"))
        assertTrue(QueryLog.recordingEnabled.value)
        record(1)
        assertEquals("host1.example", QueryLog.snapshot().single().domain)
    }

    @Test fun explicitOffClearsHistoryAndSurvivesFreshPreferences() {
        val prefs = Prefs(app)
        prefs.setQueryRecording(true)
        record(1)
        prefs.setQueryRecording(false)
        assertTrue(QueryLog.snapshot().isEmpty())
        QueryLog.enableRecording(true)
        Prefs(app).restoreQueryRecording()
        record(2)
        assertFalse(QueryLog.recording)
        assertTrue(QueryLog.snapshot().isEmpty())
    }

    @Test fun enablingAgainRestoresOnlyTheSwitchAfterProcessRestart() {
        val prefs = Prefs(app)
        val before = store.all.toMap()
        prefs.setQueryRecording(false)
        prefs.setQueryRecording(true)
        record(1)
        QueryLog.enableRecording(false) // Simulate loss of process state.
        Prefs(app).restoreQueryRecording()
        assertTrue(QueryLog.recording)
        assertTrue(QueryLog.snapshot().isEmpty())
        record(2)
        assertEquals("host2.example", QueryLog.snapshot().single().domain)
        assertEquals(before + ("query_recording" to true), store.all)
    }

    @Test fun blockmeterBurstKeepsLastRealBlockPerDomainWithoutDuplicatingRecentRows() {
        QueryLog.enableRecording(true)
        val domains = listOf("static.doubleclick.net", "securepubads.g.doubleclick.net")
        for (domain in domains) for (type in listOf(1, 65)) {
            QueryLog.record(DnsMessage.Question(domain, type), QueryStatus.BLOCKED, 0, -1, 3,
                blockedBy = listOf("HaGeZi PRO++"))
        }
        assertEquals(4, QueryLog.history().size)
        repeat(345) { i -> repeat(2) { record(i) } }
        assertEquals(500, QueryLog.snapshot().size)
        val blocks = QueryLog.history().filter { it.status == QueryStatus.BLOCKED }
        assertEquals(domains.reversed(), blocks.map { it.domain })
        assertTrue(blocks.all { it.type == 65 && it.sources == listOf("HaGeZi PRO++") })
        QueryLog.clear()
        assertTrue(QueryLog.history().isEmpty())
    }

    @Test fun retainedBlocksHaveDistinctNameAndTrafficLimitsAndClearOnOptOut() {
        QueryLog.enableRecording(true)
        repeat(501) { i ->
            QueryLog.record(DnsMessage.Question("x$i.example", 1), QueryStatus.BLOCKED, 0, -1, 3,
                blockedBy = listOf("List"))
        }
        repeat(500) { record(it) }
        assertEquals(1000, QueryLog.history().size)
        assertEquals("x1.example", QueryLog.history().last().domain)
        repeat(1500) { record(it) }
        assertEquals(500, QueryLog.history().size)
        assertTrue(QueryLog.history().none { it.status == QueryStatus.BLOCKED })
        QueryLog.record(DnsMessage.Question("hidden.example", 1), QueryStatus.BLOCKED, 0, -1, 3)
        repeat(500) { record(it) }
        assertEquals(501, QueryLog.history().size)
        QueryLog.enableRecording(false)
        QueryLog.enableRecording(true)
        assertTrue(QueryLog.history().isEmpty())
    }

    @Test fun clearingTheBoundedLogKeepsRecordingOn() {
        Prefs(app).setQueryRecording(true)
        repeat(501) { record(it) }
        assertEquals(500, QueryLog.snapshot().size)
        assertEquals("host1.example", QueryLog.snapshot().last().domain)
        QueryLog.clear()
        assertTrue(QueryLog.recording)
        record(502)
        assertEquals("host502.example", QueryLog.snapshot().single().domain)
    }
}
