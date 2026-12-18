package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test

class RouteRecoveryTest {
    private var current = true
    private var pending: Runnable? = null
    private var delay = -1L
    private val reports = mutableListOf<Boolean>()
    private lateinit var finish: (Boolean) -> Unit
    private val watch = RouteRecovery(
        current = { current },
        schedule = { task, ms -> assertNull(pending); pending = task; delay = ms },
        remove = { if (pending === it) pending = null },
        check = { finish = it },
        report = { reports.add(it) },
    )

    private fun runCheck() {
        val task = requireNotNull(pending)
        pending = null
        task.run()
    }

    @Test fun startupConflictAndRecoveryDoNotNeedASecondStart() {
        watch.request(1800)
        runCheck()
        finish(false)
        assertEquals(2000L, delay)
        runCheck()
        finish(true)
        assertEquals(listOf(false, true), reports)
        assertNull(pending)
    }

    @Test fun repeatedFailuresBackOffAndSuccessResetsBudget() {
        watch.request()
        for (ms in listOf(2000L,4000L,8000L,16000L,32000L,60000L,60000L)) {
            runCheck()
            finish(false)
            assertEquals(ms, delay)
        }
        runCheck()
        finish(true)
        assertNull(pending)
        watch.request()
        runCheck()
        finish(false)
        assertEquals(2000L, delay)
    }

    @Test fun cellularHandoverCoalescesAndDiscardsOldFailure() {
        watch.request()
        runCheck()
        repeat(30) { watch.request() }
        assertNull(pending)
        finish(false)
        assertTrue(reports.isEmpty())
        assertEquals(400L, delay)
        runCheck()
        finish(true)
        assertEquals(listOf(true), reports)
    }

    @Test fun newNetworkOverridesAnOutstandingRetry() {
        watch.request()
        repeat(8) { runCheck(); finish(false) }
        repeat(6) { watch.request() }
        assertEquals(400L, delay)
        runCheck()
        finish(true)
        assertNull(pending)
    }

    @Test fun manualStopCancelsRetryAndAnyDelayedNetworkSignal() {
        watch.request()
        runCheck()
        finish(false)
        watch.stop()
        watch.request()
        assertNull(pending)
        assertEquals(listOf(false), reports)
    }

    @Test fun stoppedReaderIgnoresLateSuccess() {
        watch.request()
        runCheck()
        watch.stop()
        finish(true)
        assertNull(pending)
        assertTrue(reports.isEmpty())
    }

    @Test fun replacedSessionCannotRetryOrAdvertiseProtection() {
        watch.request()
        runCheck()
        current = false
        finish(false)
        watch.request()
        assertNull(pending)
        assertTrue(reports.isEmpty())
    }
}
